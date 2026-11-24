// Package mobile exposes the native VPN boundary using gomobile-compatible types.
//
// Android transfers descriptor ownership on every attach/replacement call,
// including failure. Route callbacks may synchronously replace the descriptor;
// the adapter and libp2p node remain stable for the session.
//
// iOS uses separate management and provider engines. Management owns profiles and
// HTTP; the provider starts only from a SHA-256-pinned, all-inline private snapshot
// and writes generated artifacts exclusively beneath a new runtime session root.
// Neither mobile HTTP surface permits direct connect/disconnect: the OS owns
// permission, VPN service lifetime, and provider shutdown.
package mobile

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/kevinpthorne/p2p-vpn/pkg/api"
	"github.com/kevinpthorne/p2p-vpn/pkg/vpn"
)

// PlatformTunCallback is implemented by the OS VPN service/provider. Route
// callbacks finish only after the OS has committed its network configuration.
type PlatformTunCallback interface {
	OnConfigure(ipCIDR string) error
	OnAddRoute(subnetCIDR string) error
	OnDeleteRoute(subnetCIDR string) error
	ProtectSocket(fd int) bool
	OnStatusChanged(connected bool, profileName string, virtualIP string)
}

// IOSRuntimeBridge forwards a single correlated request to the running provider.
// Native implementations must use a background queue and finish within 5 seconds.
type IOSRuntimeBridge interface {
	Request(message string) (string, error)
}

// Engine owns one native session. transition serializes attach/start/stop, but
// descriptor replacement deliberately does not take it: OnConfigure/AddRoute
// can synchronously replace a descriptor during ConnectProfile/StartNode.
type Engine struct {
	transition     sync.Mutex
	mu             sync.Mutex
	sessionContext context.Context
	cancelSession  context.CancelFunc
	stops          int
	dnsServers     []string
	nextDNSServer  uint64
	root           string
	server         *api.Server
	callback       PlatformTunCallback
	bridge         IOSRuntimeBridge
	fd             *vpn.FdTun
	channel        *vpn.ChannelTun
	adapter        vpn.TunInterface
	profileID      string
	runtimeRoot    string
	provider       bool
	serverStopped  bool
	httpServer     *http.Server
	httpDone       chan error
	httpCancel     context.CancelFunc
}

// rootMu makes setting the process default and capturing an instance root atomic
// across engines. Running servers and nodes retain their own root afterward.
var rootMu sync.Mutex

func serverAtRoot(dir string) (*api.Server, string, error) {
	rootMu.Lock()
	defer rootMu.Unlock()
	vpn.SetDataDir(dir)
	root, err := vpn.GetDataDir()
	if err != nil {
		return nil, "", err
	}
	return api.NewServer(), root, nil
}

func NewEngine(dataDir string, cb PlatformTunCallback) (*Engine, error) {
	if cb == nil {
		return nil, errors.New("native TUN callbacks are required")
	}
	s, root, err := serverAtRoot(dataDir)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	e := &Engine{root: root, server: s, callback: cb, sessionContext: ctx, cancelSession: cancel}
	if err := e.configureServer(s, false); err != nil {
		cancel()
		return nil, err
	}
	return e, nil
}

func NewIOSManagementEngine(dataDir string, bridge IOSRuntimeBridge) (*Engine, error) {
	if bridge == nil {
		return nil, errors.New("iOS runtime bridge is required")
	}
	s, root, err := serverAtRoot(dataDir)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	e := &Engine{root: root, server: s, bridge: bridge, sessionContext: ctx, cancelSession: cancel}
	if err := e.configureServer(s, false); err != nil {
		cancel()
		return nil, err
	}
	return e, nil
}

func (e *Engine) configureServer(s *api.Server, provider bool) error {
	if e.bridge != nil {
		return s.SetRuntimeClient(runtimeBridge{bridge: e.bridge})
	}
	if err := s.SetTunFactory(func(p api.Profile) (vpn.TunInterface, func(), error) {
		e.mu.Lock()
		tun, id := e.adapter, e.profileID
		e.mu.Unlock()
		if tun == nil || p.ID != id {
			return nil, nil, errors.New("native VPN requires an attached adapter for this profile")
		}
		return tun, nil, nil
	}); err != nil {
		return err
	}
	if err := s.SetOnRoutesChanged(e.notifyStatus); err != nil {
		return err
	}
	var options *vpn.HostNetworkOptions
	if provider {
		// Network Extension owns underlay routing; do not run desktop discovery
		// or Android VpnService.protect on provider-owned sockets.
		options = &vpn.HostNetworkOptions{}
	} else {
		control := func(network, address string, raw syscall.RawConn) error {
			var protectionErr error
			if err := raw.Control(func(fd uintptr) {
				if !e.callback.ProtectSocket(int(fd)) {
					protectionErr = fmt.Errorf("native socket protection rejected %s socket", network)
				}
			}); err != nil {
				return err
			}
			return protectionErr
		}
		dialer := &net.Dialer{Control: control}
		options = &vpn.HostNetworkOptions{SocketControl: control, Resolver: &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
				e.mu.Lock()
				if len(e.dnsServers) == 0 {
					e.mu.Unlock()
					return nil, errors.New("Android underlay has no DNS servers")
				}
				address = e.dnsServers[e.nextDNSServer%uint64(len(e.dnsServers))]
				e.nextDNSServer++
				e.mu.Unlock()
				return dialer.DialContext(ctx, network, address)
			},
		}}
	}
	return s.SetHostNetworkOptions(options)
}

// SetAndroidDNSServers replaces the numeric host:port endpoints supplied by the
// active physical network. JSON is an array of strings; an empty array clears
// DNS during network loss. Never fall back to Android's absent resolv.conf.
func (e *Engine) SetAndroidDNSServers(serversJSON string) error {
	var endpoints []string
	if err := json.Unmarshal([]byte(serversJSON), &endpoints); err != nil {
		return fmt.Errorf("Android DNS servers: %w", err)
	}
	for i, endpoint := range endpoints {
		address, err := netip.ParseAddrPort(endpoint)
		if err != nil || address.Port() == 0 {
			return fmt.Errorf("Android DNS server must be a numeric host:port: %q", endpoint)
		}
		endpoints[i] = address.String()
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.bridge != nil || e.provider {
		return errors.New("Android DNS configuration is not available to iOS engines")
	}
	e.dnsServers, e.nextDNSServer = endpoints, 0
	return nil
}

func (e *Engine) currentServer() *api.Server {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.server
}

func nativeHandler(s *api.Server) http.Handler {
	handler := s.Handler()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/connect" || r.URL.Path == "/api/disconnect" {
			http.Error(w, "use native VPN permission and lifecycle operations", http.StatusConflict)
			return
		}
		handler.ServeHTTP(w, r)
	})
}

func (e *Engine) StartAPIServer(port int) error {
	e.transition.Lock()
	defer e.transition.Unlock()
	if port < 0 || port > 65535 {
		return errors.New("invalid API port")
	}
	e.mu.Lock()
	if e.provider || e.httpServer != nil || e.stops != 0 {
		e.mu.Unlock()
		return errors.New("provider engines cannot listen; management listener may only start once")
	}
	stopped := e.serverStopped
	e.mu.Unlock()
	if stopped {
		s, _, err := serverAtRoot(e.root)
		if err != nil {
			return err
		}
		if err := e.configureServer(s, false); err != nil {
			return err
		}
		e.mu.Lock()
		e.server, e.serverStopped = s, false
		e.sessionContext, e.cancelSession = context.WithCancel(context.Background())
		e.mu.Unlock()
	}
	listener, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &http.Server{Addr: listener.Addr().String(), Handler: nativeHandler(e.currentServer()), BaseContext: func(net.Listener) context.Context { return ctx }, ReadHeaderTimeout: 10 * time.Second}
	done := make(chan error, 1)
	e.mu.Lock()
	e.httpServer, e.httpDone, e.httpCancel = s, done, cancel
	e.mu.Unlock()
	go func() {
		err := s.Serve(listener)
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}
		done <- err
		close(done)
	}()
	return nil
}

func (e *Engine) StopAPIServer() error {
	e.beginStop()
	defer e.endStop()
	e.transition.Lock()
	err := e.stopTunnelLocked()
	e.mu.Lock()
	s, done, cancel := e.httpServer, e.httpDone, e.httpCancel
	e.httpServer, e.httpDone, e.httpCancel = nil, nil, nil
	server := e.server
	e.serverStopped = true
	e.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	err = errors.Join(err, server.Stop())
	if s != nil {
		ctx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		if shutdownErr := s.Shutdown(ctx); shutdownErr != nil {
			err = errors.Join(err, shutdownErr, s.Close())
		}
		stop()
		err = errors.Join(err, <-done)
	}
	e.transition.Unlock()
	e.notifyStatus()
	return err
}

func (e *Engine) ProfileJSON(profileID string) (string, error) {
	p, err := e.currentServer().Profile(profileID)
	if err != nil {
		return "", err
	}
	return profileJSON(p)
}

func consumeFD(fd int) {
	if fd < 0 {
		return
	}
	if f := os.NewFile(uintptr(fd), "rejected-native-tun"); f != nil {
		_ = f.Close()
	}
}

func (e *Engine) AttachAndroidTun(fd int, profileID string) error {
	e.transition.Lock()
	e.mu.Lock()
	unavailable := e.bridge != nil || e.provider || e.adapter != nil || e.serverStopped || e.stops != 0
	ctx := e.sessionContext
	e.mu.Unlock()
	if unavailable {
		consumeFD(fd)
		e.transition.Unlock()
		return errors.New("native engine cannot attach another Android TUN")
	}
	p, profileErr := e.currentServer().Profile(profileID)
	if profileErr != nil || p.Mode != "endpoint" {
		consumeFD(fd)
		e.transition.Unlock()
		if profileErr != nil {
			return profileErr
		}
		return errors.New("Android VPN requires endpoint mode")
	}
	tun, err := vpn.NewFdTun(fd, "android-vpn", e.callback)
	if err != nil {
		e.transition.Unlock()
		return err
	}
	e.mu.Lock()
	e.fd, e.adapter, e.profileID = tun, tun, profileID
	e.mu.Unlock()
	err = e.currentServer().ConnectProfile(ctx, profileID)
	if err != nil {
		e.mu.Lock()
		e.fd, e.adapter, e.profileID = nil, nil, ""
		e.mu.Unlock()
		err = errors.Join(err, tun.Close())
	}
	e.transition.Unlock()
	e.notifyStatus()
	return err
}

func (e *Engine) ReplaceAndroidTun(fd int) error {
	e.mu.Lock()
	tun := e.fd
	e.mu.Unlock()
	if tun == nil {
		consumeFD(fd)
		return errors.New("no active Android TUN")
	}
	// ReplaceFD itself consumes late descriptors if Stop closed this generation.
	return tun.ReplaceFD(fd)
}

func (e *Engine) ReadOutboundPacket() ([]byte, error) {
	e.mu.Lock()
	tun := e.channel
	e.mu.Unlock()
	if tun == nil {
		return nil, io.EOF
	}
	for {
		packet, err := tun.ReadPacket()
		if err != nil {
			return nil, err
		}
		if isIPv4Packet(packet) {
			return packet, nil
		}
		// IPv6 and malformed packets are explicitly unsupported, not forwarded.
	}
}

func (e *Engine) WriteInboundPacket(pkt []byte) error {
	e.mu.Lock()
	tun := e.channel
	e.mu.Unlock()
	if tun == nil {
		return io.ErrClosedPipe
	}
	if !isIPv4Packet(pkt) {
		return nil
	}
	return tun.WritePacket(pkt)
}

func isIPv4Packet(packet []byte) bool {
	if len(packet) < 20 || packet[0]>>4 != 4 {
		return false
	}
	header := int(packet[0]&15) * 4
	total := int(packet[2])<<8 | int(packet[3])
	return header >= 20 && header <= len(packet) && total >= header && total == len(packet)
}

// Cancellation never waits for transition: a connecting peer may be holding it.
// Count concurrent stops so none can reopen admission while another is pending.
func (e *Engine) beginStop() {
	e.mu.Lock()
	e.stops++
	cancel := e.cancelSession
	e.mu.Unlock()
	cancel()
}

func (e *Engine) endStop() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.stops--
	if e.stops == 0 && !e.serverStopped {
		e.sessionContext, e.cancelSession = context.WithCancel(context.Background())
	}
}

func (e *Engine) StopTunnel() error {
	if e.bridge != nil {
		return errors.New("stop iOS VPN through native provider lifecycle")
	}
	e.beginStop()
	defer e.endStop()
	e.transition.Lock()
	err := e.stopTunnelLocked()
	e.transition.Unlock()
	e.notifyStatus()
	return err
}

func (e *Engine) stopTunnelLocked() error {
	e.mu.Lock()
	adapter, root := e.adapter, e.runtimeRoot
	e.fd, e.channel, e.adapter, e.profileID, e.runtimeRoot = nil, nil, nil, "", ""
	s := e.server
	e.mu.Unlock()
	// Closing before Disconnect wakes native packet readers and replacement I/O.
	var err error
	if adapter != nil {
		err = adapter.Close()
	}
	if e.bridge == nil {
		err = errors.Join(err, s.Disconnect())
	}
	if root != "" {
		err = errors.Join(err, os.RemoveAll(root))
	}
	return err
}

func (e *Engine) notifyStatus() {
	if e.callback == nil {
		return
	}
	status, err := e.currentServer().Status()
	if err != nil {
		return
	}
	connected, _ := status["connected"].(bool)
	e.mu.Lock()
	starting := e.adapter != nil && !connected
	e.mu.Unlock()
	// Route publication can occur before Server publishes a successful start.
	// In particular, false here must not tell Android to stop its new service.
	if starting {
		return
	}
	name, _ := status["active_profile"].(string)
	ip, _ := status["virtual_ip"].(string)
	e.callback.OnStatusChanged(connected, name, ip)
}

func (e *Engine) HandleRuntimeMessage(message string) (string, error) {
	e.mu.Lock()
	provider, s := e.provider, e.server
	e.mu.Unlock()
	if !provider {
		return "", errors.New("runtime messages require an iOS provider engine")
	}
	return s.HandleRuntimeMessage(message)
}

type runtimeBridge struct{ bridge IOSRuntimeBridge }

func (b runtimeBridge) Request(ctx context.Context, message string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	type response struct {
		message string
		err     error
	}
	done := make(chan response, 1)
	go func() { value, err := b.bridge.Request(message); done <- response{value, err} }()
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case result := <-done:
		return result.message, result.err
	}
}
