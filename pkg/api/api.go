package api

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/kevinpthorne/p2p-vpn/pkg/vpn"
)

// TunFactory transfers ownership of the adapter to the session. Its cleanup is
// called after node teardown, including when startup fails.
type TunFactory func(profile Profile) (vpn.TunInterface, func(), error)

type listenerGeneration struct {
	http   *http.Server
	cancel context.CancelFunc
	done   chan struct{}
	err    error // written before done is closed
}

// Server owns a single VPN session and restartable HTTP listener. transitionMu
// serializes session and profile transactions; mu only protects metadata.
type Server struct {
	transitionMu      sync.Mutex
	mu                sync.Mutex
	ActiveNode        *vpn.Node
	CancelNode        context.CancelFunc
	ActiveProfile     *Profile
	SelectedProfileID string
	UptimeStart       time.Time
	ActivePeerID      string
	dataDir           string
	storageErr        error
	tunFactory        TunFactory
	networkOptions    *vpn.HostNetworkOptions
	onRoutesChanged   func()
	initialized       bool
	stopped           bool
	disconnecting     int
	streamWorkers     sync.WaitGroup
	sessionWorkers    sync.WaitGroup
	nodeCleanup       func()
	serverMu          sync.Mutex
	generation        *listenerGeneration
	serverContext     context.Context
	serverCancel      context.CancelFunc
	muxOnce           sync.Once
	mux               *http.ServeMux
	lastRxBytes       uint64
	lastTxBytes       uint64
	lastSpeedTime     time.Time
	currentDownSpeed  float64
	currentUpSpeed    float64
	runtimeClient     RuntimeClient
	runtimeMu         sync.Mutex
	runtimeSession    string
	runtimeRevision   string
	runtimeRequestID  atomic.Uint64
}

func NewServer() *Server {
	dir, err := vpn.GetDataDir()
	ctx, cancel := context.WithCancel(context.Background())
	return &Server{dataDir: dir, storageErr: err, serverContext: ctx, serverCancel: cancel}
}

// Handler returns an instance-owned router, usable with an external listener.
func (s *Server) Handler() http.Handler {
	s.mu.Lock()
	s.initialized = true
	s.mu.Unlock()
	s.muxOnce.Do(func() {
		mux := http.NewServeMux()
		mux.HandleFunc("/", s.handleApp)
		mux.HandleFunc("/api/status", s.handleStatus)
		mux.HandleFunc("/api/profiles", s.handleProfiles)
		mux.HandleFunc("/api/profiles/active", s.handleProfilesActive)
		mux.HandleFunc("/api/profiles/export", s.handleProfilesExport)
		mux.HandleFunc("/api/profiles/import", s.handleProfilesImport)
		mux.HandleFunc("/api/identities/info", s.handleIdentityInfo)
		mux.HandleFunc("/api/identities/generate", s.handleIdentityGenerate)
		mux.HandleFunc("/api/signatures/install", s.handleSignatureInstall)
		mux.HandleFunc("/api/connect", s.handleConnect)
		mux.HandleFunc("/api/disconnect", s.handleDisconnect)
		mux.HandleFunc("/api/logs", s.handleSSELogs)
		mux.HandleFunc("/api/routes/select", s.handleRoutesSelect)
		mux.HandleFunc("/api/pki/generate-ca", s.handlePKIGenerateCA)
		mux.HandleFunc("/api/pki/sign", s.handlePKISign)
		s.mux = mux
	})
	return s.mux
}

func (s *Server) SetTunFactory(factory TunFactory) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.initialized {
		return errors.New("TUN factory must be registered before server use")
	}
	s.tunFactory = factory
	return nil
}

func (s *Server) SetHostNetworkOptions(options *vpn.HostNetworkOptions) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.initialized {
		return errors.New("host network options must be registered before server use")
	}
	s.networkOptions = copyNetworkOptions(options)
	return nil
}

// SetOnRoutesChanged registers the native observer before server use. The core
// invokes it after route-state publication and outside routing/metadata locks.
func (s *Server) SetOnRoutesChanged(callback func()) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.initialized {
		return errors.New("route observer must be registered before server use")
	}
	s.onRoutesChanged = callback
	return nil
}

func copyNetworkOptions(options *vpn.HostNetworkOptions) *vpn.HostNetworkOptions {
	if options == nil {
		return nil
	}
	copy := *options
	if options.UnderlayInterface != nil {
		iface := *options.UnderlayInterface
		iface.HardwareAddr = append(net.HardwareAddr(nil), iface.HardwareAddr...)
		copy.UnderlayInterface = &iface
	}
	return &copy
}

// Start binds and validates TLS synchronously; serving happens in the background.
func (s *Server) Start(host string, port int, certFile, keyFile string, shouldOpenBrowser bool) error {
	s.serverMu.Lock()
	defer s.serverMu.Unlock()
	if s.generation != nil {
		select {
		case <-s.generation.done:
		default:
			return errors.New("API server is already running")
		}
	}
	if (certFile == "") != (keyFile == "") {
		return errors.New("both TLS certificate and key are required")
	}
	var tlsConfig *tls.Config
	if certFile != "" {
		cert, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return err
		}
		tlsConfig = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	}
	listener, err := net.Listen("tcp", net.JoinHostPort(host, fmt.Sprint(port)))
	if err != nil {
		return err
	}
	if tlsConfig != nil {
		listener = tls.NewListener(listener, tlsConfig)
	}
	s.mu.Lock()
	s.serverCancel()
	ctx, cancel := context.WithCancel(context.Background())
	s.serverContext, s.serverCancel = ctx, cancel
	s.stopped = false
	s.mu.Unlock()
	generation := &listenerGeneration{cancel: cancel, done: make(chan struct{})}
	generation.http = &http.Server{Addr: listener.Addr().String(), Handler: s.Handler(), BaseContext: func(net.Listener) context.Context { return ctx }}
	s.generation = generation
	captureLogs()
	go func() {
		err := generation.http.Serve(listener)
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}
		generation.cancel()
		generation.err = err
		close(generation.done)
	}()
	if shouldOpenBrowser {
		scheme := "http"
		if tlsConfig != nil {
			scheme = "https"
		}
		browserHost := host
		if host == "0.0.0.0" || host == "::" || host == "" {
			browserHost = "127.0.0.1"
		}
		actualPort := listener.Addr().(*net.TCPAddr).Port
		go openBrowser(scheme + "://" + net.JoinHostPort(browserHost, fmt.Sprint(actualPort)) + "/")
	}
	return nil
}

// Wait waits for the listener generation current at the time of the call.
func (s *Server) Wait() error {
	s.serverMu.Lock()
	generation := s.generation
	s.serverMu.Unlock()
	if generation == nil {
		return nil
	}
	<-generation.done
	return generation.err
}

// Stop tears down the node, ends streams and sampling, and drains HTTP requests.
func (s *Server) Stop() error {
	s.serverMu.Lock()
	defer s.serverMu.Unlock()
	// Cancel before waiting for a startup that owns transitionMu.
	s.mu.Lock()
	s.stopped = true
	s.serverCancel()
	cancelNode := s.CancelNode
	s.mu.Unlock()
	if cancelNode != nil {
		cancelNode()
	}
	s.transitionMu.Lock()
	err := s.disconnectLocked()
	s.transitionMu.Unlock()
	generation := s.generation
	if generation == nil {
		s.streamWorkers.Wait()
		return err
	}
	generation.cancel()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if shutdownErr := generation.http.Shutdown(ctx); shutdownErr != nil {
		err = errors.Join(err, shutdownErr, generation.http.Close())
	}
	<-generation.done
	s.streamWorkers.Wait()
	return errors.Join(err, generation.err)
}

func (s *Server) resetSpeedsLocked() {
	s.lastRxBytes, s.lastTxBytes = 0, 0
	s.currentDownSpeed, s.currentUpSpeed = 0, 0
	s.lastSpeedTime = time.Now()
}

func (s *Server) sampleSpeeds(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			s.mu.Lock()
			var rx, tx uint64
			if s.ActiveNode != nil {
				rx = atomic.LoadUint64(&s.ActiveNode.RxBytes)
				tx = atomic.LoadUint64(&s.ActiveNode.TxBytes)
			}
			elapsed := now.Sub(s.lastSpeedTime).Seconds()
			if !s.lastSpeedTime.IsZero() && elapsed > 0 && rx >= s.lastRxBytes && tx >= s.lastTxBytes {
				s.currentDownSpeed = float64(rx-s.lastRxBytes) / elapsed
				s.currentUpSpeed = float64(tx-s.lastTxBytes) / elapsed
			} else {
				s.currentDownSpeed, s.currentUpSpeed = 0, 0
			}
			s.lastRxBytes, s.lastTxBytes, s.lastSpeedTime = rx, tx, now
			s.mu.Unlock()
		}
	}
}

func captureLogs() {
	log.SetOutput(io.MultiWriter(os.Stderr, broker))
}

// LogBroker retains a bounded history and never blocks log writers on readers.
type LogBroker struct {
	mu          sync.Mutex
	subscribers map[chan string]bool
	history     []LogEntry
	maxHistory  int
	sequence    uint64
}

var broker = &LogBroker{subscribers: make(map[chan string]bool), maxHistory: 500}

func (b *LogBroker) Write(p []byte) (int, error) {
	line := strings.TrimRight(string(p), "\r\n")
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sequence++
	b.history = append(b.history, LogEntry{Sequence: b.sequence, Line: line})
	if len(b.history) > b.maxHistory {
		b.history = b.history[len(b.history)-b.maxHistory:]
	}
	for ch := range b.subscribers {
		select {
		case ch <- line:
		default:
		}
	}
	return len(p), nil
}

func (b *LogBroker) Subscribe() chan string {
	b.mu.Lock()
	defer b.mu.Unlock()
	capacity := len(b.history) + 100
	ch := make(chan string, capacity)
	b.subscribers[ch] = true
	for _, entry := range b.history {
		ch <- entry.Line
	}
	return ch
}

func (b *LogBroker) Unsubscribe(ch chan string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.subscribers[ch] {
		delete(b.subscribers, ch)
		close(ch)
	}
}
