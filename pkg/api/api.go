package api

import (
	"bufio"
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/kevinpthorne/p2p-vpn/pkg/pki"
	"github.com/kevinpthorne/p2p-vpn/pkg/vpn"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/peerstore"
	"github.com/libp2p/go-libp2p/p2p/discovery/routing"
	"github.com/multiformats/go-multiaddr"
)

// --- Profile structures ---

// --- Global API and VPN Control State ---
var (
	ApiActiveProfile     *Profile
	ApiSelectedProfileID string
	ApiVPNContext        context.Context
	ApiVPNCancel         context.CancelFunc
	ApiVPNMutex          sync.Mutex
	ApiVPNUptimeStart    time.Time
	ApiActiveIP          string
	ApiActiveCluster     string
	ApiActiveMode        string
	ApiActivePeerID      string

	// Bandwidth tracking
	lastRxBytes      uint64
	lastTxBytes      uint64
	lastSpeedTime    time.Time
	currentDownSpeed float64
	currentUpSpeed   float64
	speedMutex       sync.Mutex
)

// --- Log Interception & SSE System ---
type LogBroker struct {
	mu          sync.Mutex
	subscribers map[chan string]bool
	history     []string
	maxHistory  int
}

var broker = &LogBroker{
	subscribers: make(map[chan string]bool),
	history:     make([]string, 0),
	maxHistory:  500,
}

func (b *LogBroker) Write(p []byte) (n int, err error) {
	line := string(p)
	// Strip trailing newline for SSE clean distribution
	lineClean := strings.TrimRight(line, "\r\n")

	b.mu.Lock()
	b.history = append(b.history, lineClean)
	if len(b.history) > b.maxHistory {
		b.history = b.history[1:]
	}
	// Notify active SSE connections
	for ch := range b.subscribers {
		select {
		case ch <- lineClean:
		default:
			// Non-blocking write to prevent sluggish main loops if client is slow
		}
	}
	b.mu.Unlock()

	return len(p), nil
}

func (b *LogBroker) Subscribe() chan string {
	b.mu.Lock()
	defer b.mu.Unlock()
	ch := make(chan string, 100)
	b.subscribers[ch] = true

	// Send history to new subscriber so they don't see an empty screen
	for _, line := range b.history {
		ch <- line
	}
	return ch
}

func (b *LogBroker) Unsubscribe(ch chan string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.subscribers, ch)
	close(ch)
}

// --- Profiles File Storage Helpers ---

// --- Start the API Server ---
func StartAPIServer(host string, port int, certFile, keyFile string, shouldOpenBrowser bool) {
	// Intercept logger outputs to broadcast via SSE
	log.SetOutput(io.MultiWriter(os.Stderr, broker))

	// Setup speed tracking calculations
	go func() {
		lastSpeedTime = time.Now()
		for {
			time.Sleep(1 * time.Second)
			speedMutex.Lock()
			now := time.Now()
			elapsed := now.Sub(lastSpeedTime).Seconds()
			if elapsed > 0 {
				rx := atomic.LoadUint64(&vpn.TotalRxBytes)
				tx := atomic.LoadUint64(&vpn.TotalTxBytes)

				currentDownSpeed = float64(rx-lastRxBytes) / elapsed
				currentUpSpeed = float64(tx-lastTxBytes) / elapsed

				lastRxBytes = rx
				lastTxBytes = tx
				lastSpeedTime = now
			}
			speedMutex.Unlock()
		}
	}()

	// Serve Static Files from embed.FS
	http.HandleFunc("/", handleApp)

	// API Routing
	http.HandleFunc("/api/status", handleStatus)
	http.HandleFunc("/api/profiles", handleProfiles)
	http.HandleFunc("/api/profiles/active", handleProfilesActive)
	http.HandleFunc("/api/identities/info", handleIdentityInfo)
	http.HandleFunc("/api/identities/generate", handleIdentityGenerate)
	http.HandleFunc("/api/signatures/install", handleSignatureInstall)
	http.HandleFunc("/api/connect", handleConnect)
	http.HandleFunc("/api/disconnect", handleDisconnect)
	http.HandleFunc("/api/logs", handleSSELogs)
	http.HandleFunc("/api/pki/generate-ca", handlePKIGenerateCA)
	http.HandleFunc("/api/pki/sign", handlePKISign)

	scheme := "http"
	useTLS := certFile != "" && keyFile != ""
	if useTLS {
		scheme = "https"
	}

	addr := fmt.Sprintf("%s:%d", host, port)
	log.Printf("🌐 Built-in Web Server starting at %s://%s/", scheme, addr)

	// Open default browser automatically
	if shouldOpenBrowser {
		browserHost := host
		if host == "0.0.0.0" {
			browserHost = "127.0.0.1"
		}
		go openBrowser(fmt.Sprintf("%s://%s:%d/", scheme, browserHost, port))
	}

	var err error
	if useTLS {
		err = http.ListenAndServeTLS(addr, certFile, keyFile, nil)
	} else {
		err = http.ListenAndServe(addr, nil)
	}

	if err != nil {
		log.Fatalf("❌ API server error: %v", err)
	}
}

// --- API Route Handlers ---

// Write signatures directly into folder

// PKI Helper: Generate CA

// PKI Helper: Sign Peer ID

// --- Background Runner for the Core VPN daemon thread ---
func runVPNDaemon(ctx context.Context, p *Profile) {
	log.Printf("🚀 Starting VPN daemon for profile: %q", p.Name)

	// Clean references from previous runs
	vpn.ActiveHost = nil
	vpn.ActiveDHT = nil
	vpn.ActiveRoutingTable = nil
	vpn.ActiveTun = nil

	// Overwrite or create Data Key file if a raw key string was pasted
	dataKeyPath := ""
	if p.DataKey != "" {
		if _, err := os.Stat(p.DataKey); err == nil {
			dataKeyPath = p.DataKey
		} else {
			// Write key string to temporary profiles folder
			home, _ := os.UserHomeDir()
			dir := filepath.Join(home, ".config", "p2p-vpn", "keys")
			_ = os.MkdirAll(dir, 0755)
			keyFile := filepath.Join(dir, fmt.Sprintf("%s-data.key", p.ID))
			_ = os.WriteFile(keyFile, []byte(p.DataKey), 0600)
			dataKeyPath = keyFile
		}
	}

	// 1. Initialize pki.CAPubKey
	pki.CAPubKey = nil
	if p.CaKeyPath != "" {
		pubKey, err := pki.ReadPublicKeyBytes(p.CaKeyPath)
		if err != nil {
			log.Printf("❌ Failed to read CA public key: %v", err)
			CleanupActiveVPN()
			return
		}
		pki.CAPubKey = pubKey
		log.Println("🛡️ PKI Authentication ENABLED using CA Public Key")
	}

	// 2. Initialize Node Signature
	pki.NodeSignature = nil
	// Check signature content (either file path or PEM pasted content written to file)
	sigPath := p.NodeSigContent
	if sigPath != "" {
		if _, err := os.Stat(sigPath); err != nil {
			// Try reading as raw PEM string and save
			filePath, err := writeSignatureFile(p.IdentityPath, p.NodeSigContent)
			if err == nil {
				sigPath = filePath
			}
		}

		sigPEM, err := os.ReadFile(sigPath)
		if err != nil {
			log.Printf("❌ Failed to read node signature from %q: %v", sigPath, err)
			CleanupActiveVPN()
			return
		}
		sigBytes, err := pki.DecodeSignaturePEM(sigPEM)
		if err != nil || len(sigBytes) == 0 {
			log.Printf("❌ Failed to decode node signature: %v", err)
			CleanupActiveVPN()
			return
		}
		pki.NodeSignature = sigBytes
		log.Println("🛡️ Node Signature loaded for CA verification")
	}

	// 3. Load Data Encryption Key for Endpoints
	var dataKey []byte
	if p.Mode == "endpoint" {
		if dataKeyPath != "" {
			dataKeyHex, err := os.ReadFile(dataKeyPath)
			if err != nil {
				log.Printf("❌ Failed to read datakey: %v", err)
				CleanupActiveVPN()
				return
			}
			dataKey, err = hex.DecodeString(strings.TrimSpace(string(dataKeyHex)))
			if err != nil {
				log.Printf("❌ Invalid datakey hex: %v", err)
				CleanupActiveVPN()
				return
			}
			if len(dataKey) != 32 {
				log.Printf("❌ Datakey must be 32 bytes (64 hex characters). Got %d bytes", len(dataKey))
				CleanupActiveVPN()
				return
			}
			if err := vpn.InitCipher(dataKey); err != nil {
				log.Printf("❌ Failed to initialize cipher: %v", err)
				CleanupActiveVPN()
				return
			}
			log.Println("🔒 AES-256-GCM End-to-End Encryption ENABLED")
		} else {
			log.Println("❌ Endpoint mode requires a data key!")
			CleanupActiveVPN()
			return
		}

		if p.TunIP == "" {
			log.Println("❌ Endpoint mode requires a virtual TUN IP/CIDR!")
			CleanupActiveVPN()
			return
		}
	}

	// 4. Load Node Identity Private Key
	identityPath := p.IdentityPath
	if identityPath == "" {
		identityPath = fmt.Sprintf("identity-%s.key", p.Mode)
	}
	privKey, err := vpn.GetIdentity(identityPath)
	if err != nil {
		log.Printf("❌ Failed to load identity key: %v", err)
		CleanupActiveVPN()
		return
	}

	// 5. Setup TUN Interface
	var tunIfce vpn.TunInterface
	if p.Mode == "endpoint" {
		if p.DryRun {
			log.Println("📦 Dry-run mode enabled. Simulating TUN interface...")
			tunIfce = vpn.NewMockTun("mock-tun0")
		} else {
			var err error
			tunIfce, err = vpn.NewRealTun()
			if err != nil {
				log.Printf("❌ Failed to create TUN interface: %v. Make sure to run as root (sudo).", err)
				CleanupActiveVPN()
				return
			}
		}
		vpn.ActiveTun = tunIfce

		// Configure TUN device IP
		if err := tunIfce.Configure(p.TunIP); err != nil {
			log.Printf("❌ Failed to configure TUN interface: %v", err)
			CleanupActiveVPN()
			return
		}
		log.Printf("✅ TUN Interface %s configured with IP/CIDR %s", tunIfce.Name(), p.TunIP)
	}

	// 6. Setup Routing Table & Parse Subnets
	routingTable := vpn.NewRoutingTable()
	vpn.ActiveRoutingTable = routingTable

	var advertisedSubnets []string
	if p.Advertise != "" {
		for _, s := range strings.Split(p.Advertise, ",") {
			trimmed := strings.TrimSpace(s)
			if trimmed != "" {
				advertisedSubnets = append(advertisedSubnets, trimmed)
			}
		}
	}

	// 7. Parse allowed peers
	var allowedPeers []peer.ID
	if p.AllowedPeersPath != "" {
		file, err := os.Open(p.AllowedPeersPath)
		if err == nil {
			defer file.Close()
			scanner := bufio.NewScanner(file)
			for scanner.Scan() {
				line := strings.TrimSpace(scanner.Text())
				if line == "" || strings.HasPrefix(line, "#") {
					continue
				}
				pid, err := peer.Decode(line)
				if err == nil {
					allowedPeers = append(allowedPeers, pid)
				}
			}
			log.Printf("🔒 Loaded %d allowed Peer IDs from whitelist file", len(allowedPeers))
		}

		// Auto-whitelist relays
		for _, rAddr := range p.RelayAddrs {
			ma, err := multiaddr.NewMultiaddr(rAddr)
			if err == nil {
				info, err := peer.AddrInfoFromP2pAddr(ma)
				if err == nil {
					exists := false
					for _, existing := range allowedPeers {
						if existing == info.ID {
							exists = true
							break
						}
					}
					if !exists {
						allowedPeers = append(allowedPeers, info.ID)
					}
				}
			}
		}
	}

	h, dhtObj, err := vpn.MakeHost(ctx, p.Mode, privKey, p.RelayAddrs, p.Port, p.ClusterID, allowedPeers, p.RelayMaxReservations, p.RelayMaxReservationsPerIP, p.RelayMaxReservationsPerASN, p.AutoRelayBackoff, p.AutoRelayBootDelay, p.AutoRelayMinCandidates, p.ExtDNS)
	if err != nil {
		log.Printf("❌ Failed to initialize libp2p host: %v", err)
		CleanupActiveVPN()
		return
	}
	vpn.ActiveHost = h
	vpn.ActiveDHT = dhtObj

	ApiActivePeerID = h.ID().String()

	log.Printf("---------------------------------------------")
	log.Printf("P2P VPN Node Started. Mode: %s", strings.ToUpper(p.Mode))
	log.Printf("Peer ID: %s", h.ID())
	log.Printf("Listen Port: %d", p.Port)
	log.Printf("Cluster ID: %s", p.ClusterID)
	log.Printf("---------------------------------------------")

	// 9. Connect to Relays
	relayPeerIDs := make(map[peer.ID]bool)
	if p.Mode == "endpoint" {
		for _, rAddr := range p.RelayAddrs {
			trimmed := strings.TrimSpace(rAddr)
			if trimmed != "" {
				if p2pAddr, err := multiaddr.NewMultiaddr(trimmed); err == nil {
					if info, err := peer.AddrInfoFromP2pAddr(p2pAddr); err == nil {
						relayPeerIDs[info.ID] = true
						h.Peerstore().AddAddrs(info.ID, info.Addrs, peerstore.PermanentAddrTTL)
						vpn.ConnectToPeer(ctx, h, trimmed)
					}
				}
			}
		}
	}

	// 10. Bootstrap DHT
	log.Println("🔄 Bootstrapping Kademlia DHT...")
	if err := dhtObj.Bootstrap(ctx); err != nil {
		log.Printf("❌ DHT Bootstrap failed: %v", err)
		CleanupActiveVPN()
		return
	}

	// 11. Handshake Handlers
	h.SetStreamHandler(vpn.HandshakeProtocol, func(s network.Stream) {
		localVIP := ""
		var localSubs []string
		if p.Mode == "endpoint" {
			localVIP = p.TunIP
			localSubs = advertisedSubnets
		}
		vpn.HandleIncomingHandshake(ctx, h, s, p.Mode, localVIP, localSubs, routingTable, tunIfce, pki.CAPubKey, pki.NodeSignature, p.DisableIPAuth)
	})

	if p.Mode == "endpoint" {
		h.SetStreamHandler(vpn.TunnelProtocol, func(s network.Stream) {
			remotePeer := s.Conn().RemotePeer()
			log.Printf("📥 Incoming tunnel data stream established from %s", remotePeer)

			routingTable.SetStream(remotePeer, s)
			defer s.Close()
			defer routingTable.ClearStreamIfMatches(remotePeer, s)

			for {
				packet, err := vpn.ReadFrame(s, dataKey)
				if err != nil {
					break
				}
				if tunIfce != nil {
					if _, err := tunIfce.Write(packet); err != nil {
						log.Printf("⚠️ Failed to inject packet to TUN interface: %v", err)
					}
				}
			}
			log.Printf("❌ Incoming tunnel data stream closed from %s", remotePeer)
		})
	}

	h.Network().Notify(&network.NotifyBundle{
		ConnectedF: func(n network.Network, conn network.Conn) {
			remotePeer := conn.RemotePeer()
			log.Printf("🔌 Connected to peer: %s", remotePeer)
			if routingTable.HasPeer(remotePeer) {
				return
			}
			vpn.StartCAAuthKicker(ctx, h, routingTable, remotePeer, pki.CAPubKey)

			localVIP := ""
			var localSubs []string
			if p.Mode == "endpoint" {
				localVIP = p.TunIP
				localSubs = advertisedSubnets
			}

			go vpn.PushHandshake(ctx, h, remotePeer, p.Mode, localVIP, localSubs, routingTable, tunIfce, pki.CAPubKey, pki.NodeSignature, p.DisableIPAuth)
		},
		DisconnectedF: func(n network.Network, conn network.Conn) {
			remotePeer := conn.RemotePeer()
			log.Printf("❌ Disconnected from peer: %s", remotePeer)
			virtualIP, subnets := routingTable.UnregisterPeer(remotePeer)
			if virtualIP != "" && tunIfce != nil {
				log.Printf("🧹 Cleaning up routes for disconnected peer %s", remotePeer)
				for _, s := range subnets {
					tunIfce.DeleteRoute(s)
				}
			}
		},
	})

	// 12. Discovery Loop
	routingDiscovery := routing.NewRoutingDiscovery(dhtObj)
	if p.Mode == "endpoint" {
		go func() {
			for {
				log.Println("📢 Advertising presence in DHT...")
				_, err := routingDiscovery.Advertise(ctx, p.ClusterID)
				if err != nil {
					log.Printf("⚠️ Advertisement error: %v", err)
				} else {
					log.Println("📢 Successfully advertised presence in DHT")
				}
				select {
				case <-ctx.Done():
					return
				case <-time.After(30 * time.Second):
				}
			}
		}()
	}

	if p.Mode == "relay" {
		log.Println("🟢 Relay Active. Waiting for peers...")
		go func() {
			for {
				log.Println("--- Relay Addresses (Share with endpoints) ---")
				for _, a := range h.Addrs() {
					log.Printf("   %s/p2p/%s", a, h.ID())
				}

				select {
				case <-ctx.Done():
					return
				case <-time.After(5 * time.Minute):
				}
			}
		}()
	} else {
		// Endpoint print addresses
		go func() {
			for {
				log.Println("--- Endpoint Current Addresses (Diagnostic) ---")
				for _, a := range h.Addrs() {
					log.Printf("   %s/p2p/%s", a, h.ID())
				}
				select {
				case <-ctx.Done():
					return
				case <-time.After(30 * time.Second):
				}
			}
		}()

		// Discovery finding loop
		go func() {
			for {
				log.Println("🔎 Searching DHT for cluster peers...")
				peerChan, err := routingDiscovery.FindPeers(ctx, p.ClusterID)
				if err != nil {
					log.Printf("⚠️ Discovery error: %v", err)
					time.Sleep(10 * time.Second)
					continue
				}

				for peerInfo := range peerChan {
					if peerInfo.ID == h.ID() {
						continue
					}
					if h.Network().Connectedness(peerInfo.ID) != network.Connected {
						log.Printf("✨ Discovered cluster peer: %s. Dialing...", peerInfo.ID)
						if err := h.Connect(ctx, peerInfo); err != nil {
							log.Printf("⚠️ Connection failed to discovered peer %s: %v", peerInfo.ID, err)
						} else {
							log.Printf("✅ Successfully connected to discovered peer %s", peerInfo.ID)
						}
					}
				}
				select {
				case <-ctx.Done():
					return
				case <-time.After(15 * time.Second):
				}
			}
		}()

		// 13. TUN Reader loop
		go func() {
			log.Println("🚀 TUN Reader Loop running...")
			buf := make([]byte, 2048)
			for {
				select {
				case <-ctx.Done():
					return
				default:
					n, err := tunIfce.Read(buf)
					if err != nil {
						time.Sleep(100 * time.Millisecond)
						continue
					}

					packet := buf[:n]
					if len(packet) < 20 {
						continue
					}

					version := packet[0] >> 4
					if version != 4 {
						continue
					}
					destIP := net.IP(packet[16:20])

					peerID, found := routingTable.LookupPeer(destIP)
					if !found {
						continue
					}

					pktCopy := make([]byte, len(packet))
					copy(pktCopy, packet)

					q := routingTable.GetOrCreateQueue(peerID, ctx, h, dataKey, tunIfce)
					select {
					case q <- pktCopy:
					default:
					}
				}
			}
		}()
	}

	// Block until context cancelled
	<-ctx.Done()

	log.Println("🧹 Shutting down VPN engine... Cleaning up routes and interfaces")
	if tunIfce != nil {
		_, _ = routingTable.UnregisterPeer("")
		tunIfce.Close()
		log.Println("👋 Closed TUN interface.")
	}
	h.Close()
	log.Println("🛑 VPN engine shutdown complete.")
}

func CleanupActiveVPN() {
	ApiVPNMutex.Lock()
	defer ApiVPNMutex.Unlock()

	if ApiVPNCancel != nil {
		ApiVPNCancel()
		ApiVPNCancel = nil
		ApiVPNContext = nil
	}
	ApiActiveProfile = nil
	ApiActiveIP = ""
	ApiActiveCluster = ""
	ApiActiveMode = ""
	ApiActivePeerID = ""
}

// Helper: Open browser cross-platform
