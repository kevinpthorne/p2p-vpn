package vpn

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/kevinpthorne/p2p-vpn/pkg/pki"
	dht "github.com/libp2p/go-libp2p-kad-dht"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/peerstore"
	"github.com/libp2p/go-libp2p/p2p/discovery/routing"
	"github.com/multiformats/go-multiaddr"
)

type Node struct {
	TxBytes      uint64 // atomic
	RxBytes      uint64 // atomic
	Config       NodeConfig
	Host         host.Host
	DHT          *dht.IpfsDHT
	RoutingTable *RoutingTable
	Tun          TunInterface
	ctx          context.Context
	cancel       context.CancelFunc
	stopOnce     sync.Once
	stopErr      error
	workerMu     sync.Mutex
	stopping     bool
	workers      sync.WaitGroup
	holePunch    holePunchTracker
	masquerade   io.Closer
}

func NewNode(cfg NodeConfig) *Node {
	return &Node{
		Config: cfg,
	}
}

func (d *Node) Start(parentCtx context.Context) (startErr error) {
	d.ctx, d.cancel = context.WithCancel(parentCtx)
	d.Tun = d.Config.CustomTun
	defer func() {
		if startErr != nil {
			startErr = errors.Join(startErr, d.Stop())
		}
	}()
	if err := d.ctx.Err(); err != nil {
		return err
	}
	masqueradePrefixes, err := validateMasqueradeConfig(d.Config)
	if err != nil {
		return err
	}
	log.Printf("🚀 Starting VPN node in %s mode", d.Config.Mode)

	privKey, dataKey, err := prepareNodeCredentials(&d.Config)
	if err != nil {
		return err
	}
	d.RoutingTable = NewRoutingTable()
	if err := d.RoutingTable.SetRouteFilter(d.Config.IgnoredSubnets, d.Config.AcceptExitNode); err != nil {
		return err
	}
	d.RoutingTable.SetOnRoutesChanged(d.Config.OnRoutesChanged)
	networkOptions := d.Config.NetworkOptions
	if d.Config.Mode == "endpoint" && !d.Config.DryRun && d.Config.CustomTun == nil {
		networkOptions, err = DiscoverHostNetworkOptions()
		if err != nil {
			return fmt.Errorf("protect VPN underlay: %w", err)
		}
	}
	if networkOptions != nil {
		d.RoutingTable.SetExitValidator(networkOptions.ValidateExit)
	}

	// 5. TUN Interface setup
	if d.Config.Mode == "endpoint" {
		if d.Config.CustomTun != nil {
			d.Tun = d.Config.CustomTun
		} else if d.Config.DryRun {
			log.Println("📦 Dry-run mode enabled. Simulating TUN interface...")
			d.Tun = NewMockTun("mock-tun0")
		} else {
			tunIfce, err := NewRealTun(d.Config.TunIP)
			if err != nil {
				return fmt.Errorf("failed to create TUN interface (make sure to run as root): %v", err)
			}
			d.Tun = tunIfce
		}
		if protected, ok := d.Tun.(interface {
			setHostNetworkOptions(*HostNetworkOptions) error
		}); ok {
			if err := protected.setHostNetworkOptions(networkOptions); err != nil {
				return fmt.Errorf("set TUN protected underlay: %w", err)
			}
		}

		if err := d.Tun.Configure(d.Config.TunIP); err != nil {
			return fmt.Errorf("failed to configure TUN interface: %v", err)
		}
		if d.Config.Masquerade {
			masquerade, err := installNodeMasquerade(d.Tun.Name(), masqueradePrefixes)
			if err != nil {
				return err
			}
			d.masquerade = masquerade
			log.Printf("IPv4 masquerade enabled for TUN %s to %d advertised subnet(s); forwarding and firewall policy are unchanged", d.Tun.Name(), len(masqueradePrefixes))
		}
		log.Printf("✅ TUN Interface %s configured with IP/CIDR %s", d.Tun.Name(), d.Config.TunIP)
	}

	var advertisedSubnets []string
	if d.Config.Advertise != "" {
		for _, s := range strings.Split(d.Config.Advertise, ",") {
			trimmed := strings.TrimSpace(s)
			if trimmed != "" {
				advertisedSubnets = append(advertisedSubnets, trimmed)
			}
		}
	}
	if d.Config.Mode == "endpoint" && len(advertisedSubnets) == 0 {
		log.Println("Client Endpoint Mode: advertising mesh Virtual IP only (no subnet routes advertised)")
	}
	for _, warning := range d.GatewayWarnings() {
		log.Printf("WARNING: %s: %s", warning.Code, warning.Message)
	}

	// 7. Allowed Peers
	var allowedPeers []peer.ID
	if d.Config.AllowedPeersPath != "" {
		file, err := os.Open(d.Config.AllowedPeersPath)
		if err == nil {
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
			file.Close()
			log.Printf("🔒 Loaded %d allowed Peer IDs from whitelist file", len(allowedPeers))
		}
	}

	// Bootstrap addresses extend an explicitly configured whitelist; they must
	// never turn an otherwise open client into a relay-only restricted host.
	if d.Config.AllowedPeersPath != "" {
		for _, rAddr := range d.Config.RelayAddrs {
			trimmed := strings.TrimSpace(rAddr)
			if trimmed == "" {
				continue
			}
			ma, err := multiaddr.NewMultiaddr(trimmed)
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
						log.Printf("🔌 Auto-whitelisted Relay Peer ID: %s", info.ID)
					}
				}
			}
		}
	}

	// 8. Make Host
	d.Host, d.DHT, err = MakeHost(
		d.ctx,
		d.Config.Mode,
		privKey,
		d.Config.RelayAddrs,
		d.Config.Port,
		d.Config.ClusterID,
		allowedPeers,
		d.Config.RelayMaxReservations,
		d.Config.RelayMaxReservationsPerIP,
		d.Config.RelayMaxReservationsPerASN,
		d.Config.AutoRelayBackoff,
		d.Config.AutoRelayBootDelay,
		d.Config.AutoRelayMinCandidates,
		d.Config.ExtDNS,
		networkOptions,
		&d.holePunch,
	)
	if err != nil {
		return fmt.Errorf("failed to initialize libp2p host: %v", err)
	}
	d.holePunch.attachNetwork(d.Host.Network())

	if d.Config.Mode != "ca-sign" && d.Config.Mode != "ca-verify" {
		log.Printf("🌍 Ready! Connected to %d peers. Local Peer ID: %s", len(d.Host.Network().Peers()), d.Host.ID().String())
	}
	log.Printf("---------------------------------------------")
	log.Printf("P2P VPN Node Started. Mode: %s", strings.ToUpper(d.Config.Mode))
	log.Printf("Peer ID: %s", d.Host.ID())
	log.Printf("Listen Port: %d", d.Config.Port)
	log.Printf("Cluster ID: %s", d.Config.ClusterID)
	log.Printf("---------------------------------------------")

	// 11. Handshake Handlers
	d.Host.SetStreamHandler(HandshakeProtocol, func(s network.Stream) {
		if !d.beginWorker() {
			_ = s.Close()
			return
		}
		defer d.workers.Done()
		localVIP := ""
		var localSubs []string
		if d.Config.Mode == "endpoint" {
			localVIP = d.Config.TunIP
			localSubs = advertisedSubnets
		}
		HandleIncomingHandshake(d.ctx, d.Host, s, d.Config.Mode, localVIP, localSubs, d.RoutingTable, d.Tun, pki.CAPubKey, pki.NodeSignature, d.Config.DisableIPAuth)
	})

	if d.Config.Mode == "endpoint" {
		d.Host.SetStreamHandler(TunnelProtocol, func(s network.Stream) {
			if !d.beginWorker() {
				_ = s.Close()
				return
			}
			defer d.workers.Done()
			remotePeer := s.Conn().RemotePeer()
			log.Printf("📥 Incoming tunnel data stream established from %s", remotePeer)

			if !d.RoutingTable.SetStream(remotePeer, s) {
				return
			}
			release := cancelStreamOnDone(d.ctx, s)
			defer release()
			defer s.Close()
			defer d.RoutingTable.ClearStreamIfMatches(remotePeer, s)

			for {
				packet, err := ReadFrame(s, dataKey, &d.RxBytes)
				if err != nil {
					break
				}
				if d.Tun != nil {
					if _, err := d.Tun.Write(packet); err != nil {
						log.Printf("⚠️ Failed to inject packet to TUN interface: %v", err)
					}
				}
			}
			log.Printf("❌ Incoming tunnel data stream closed from %s", remotePeer)
		})
	}

	d.Host.Network().Notify(&network.NotifyBundle{
		ConnectedF: func(n network.Network, conn network.Conn) {
			remotePeer := conn.RemotePeer()
			log.Printf("🔌 Connected to peer: %s", remotePeer)
			if d.RoutingTable.HasPeer(remotePeer) {
				return
			}
			StartCAAuthKicker(d.ctx, d.Host, d.RoutingTable, remotePeer, pki.CAPubKey)

			localVIP := ""
			var localSubs []string
			if d.Config.Mode == "endpoint" {
				localVIP = d.Config.TunIP
				localSubs = advertisedSubnets
			}

			d.run(func() {
				PushHandshake(d.ctx, d.Host, remotePeer, d.Config.Mode, localVIP, localSubs, d.RoutingTable, d.Tun, pki.CAPubKey, pki.NodeSignature, d.Config.DisableIPAuth)
			})
		},
		DisconnectedF: func(n network.Network, conn network.Conn) {
			remotePeer := conn.RemotePeer()
			log.Printf("❌ Disconnected from peer: %s", remotePeer)
			if len(n.ConnsToPeer(remotePeer)) != 0 {
				return
			}
			if err := d.RoutingTable.UnregisterPeer(remotePeer, d.Tun); err != nil {
				log.Printf("route cleanup for %s: %v", remotePeer, err)
			}
		},
	})
	// 9. Connect to Relays
	if d.Config.Mode == "endpoint" {
		if len(d.Config.RelayAddrs) == 0 {
			log.Println("⚠️ WARNING: No bootstrap relays configured. Running in local discovery/direct dialing mode.")
		} else {
			for _, rAddr := range d.Config.RelayAddrs {
				trimmed := strings.TrimSpace(rAddr)
				if trimmed != "" {
					if p2pAddr, err := multiaddr.NewMultiaddr(trimmed); err == nil {
						if info, err := peer.AddrInfoFromP2pAddr(p2pAddr); err == nil {
							d.Host.Peerstore().AddAddrs(info.ID, info.Addrs, peerstore.PermanentAddrTTL)
							ConnectToPeer(d.ctx, d.Host, trimmed)
						}
					}
				}
			}
		}
	}
	if err := d.ctx.Err(); err != nil {
		return err
	}

	// 10. Bootstrap DHT
	log.Println("🔄 Bootstrapping Kademlia DHT...")
	if err := d.DHT.Bootstrap(d.ctx); err != nil {
		d.Stop()
		return fmt.Errorf("DHT Bootstrap failed: %v", err)
	}

	// 12. Discovery Loop
	routingDiscovery := routing.NewRoutingDiscovery(d.DHT)
	if d.Config.Mode == "endpoint" {
		d.run(func() {
			for {
				log.Println("📢 Advertising presence in DHT...")
				_, err := routingDiscovery.Advertise(d.ctx, d.Config.ClusterID)
				if err != nil {
					log.Printf("⚠️ Advertisement error: %v", err)
				} else {
					log.Println("📢 Successfully advertised presence in DHT")
				}
				select {
				case <-d.ctx.Done():
					return
				case <-time.After(30 * time.Second):
				}
			}
		})
	}

	if d.Config.Mode == "relay" {
		log.Println("🟢 Relay Active. Waiting for peers...")
		d.run(func() {
			for {
				log.Println("--- Relay Addresses (Share with endpoints) ---")
				for _, a := range d.Host.Addrs() {
					log.Printf("   %s/p2p/%s", a, d.Host.ID())
				}

				select {
				case <-d.ctx.Done():
					return
				case <-time.After(5 * time.Minute):
				}
			}
		})
	} else {
		// Endpoint print addresses
		d.run(func() {
			for {
				log.Println("--- Endpoint Current Addresses (Diagnostic) ---")
				for _, a := range d.Host.Addrs() {
					log.Printf("   %s/p2p/%s", a, d.Host.ID())
				}
				select {
				case <-d.ctx.Done():
					return
				case <-time.After(30 * time.Second):
				}
			}
		})

		// Discovery finding loop
		d.run(func() {
			for {
				log.Println("🔎 Searching DHT for cluster peers...")
				peerChan, err := routingDiscovery.FindPeers(d.ctx, d.Config.ClusterID)
				if err != nil {
					log.Printf("⚠️ Discovery error: %v", err)
					select {
					case <-d.ctx.Done():
						return
					case <-time.After(10 * time.Second):
					}
					continue
				}

				for peerInfo := range peerChan {
					if peerInfo.ID == d.Host.ID() {
						continue
					}
					if d.Host.Network().Connectedness(peerInfo.ID) != network.Connected {
						log.Printf("✨ Discovered cluster peer: %s. Dialing...", peerInfo.ID)
						if err := d.Host.Connect(d.ctx, peerInfo); err != nil {
							log.Printf("⚠️ Connection failed to discovered peer %s: %v", peerInfo.ID, err)
						} else {
							log.Printf("✅ Successfully connected to discovered peer %s", peerInfo.ID)
						}
					}
				}
				select {
				case <-d.ctx.Done():
					return
				case <-time.After(15 * time.Second):
				}
			}
		})

		// 13. TUN Reader loop
		d.run(func() {
			log.Println("🚀 TUN Reader Loop running...")
			buf := make([]byte, 2048)
			for {
				select {
				case <-d.ctx.Done():
					return
				default:
					if d.Tun == nil {
						time.Sleep(100 * time.Millisecond)
						continue
					}
					n, err := d.Tun.Read(buf)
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

					peerID, found := d.RoutingTable.LookupPeer(destIP)
					if !found {
						continue
					}

					q := d.RoutingTable.GetOrCreateQueue(peerID, d.ctx, d.Host, dataKey, d.Tun, &d.TxBytes, &d.RxBytes)
					select {
					case q <- append([]byte(nil), packet...):
					default:
					}
				}
			}
		})
	}

	// 14. Background lifecycle manager
	if d.Config.Mode == "endpoint" {
		d.run(d.watchNetworkResume)
		d.run(d.maintainBootstrapPeers)
	}
	go func() {
		<-d.ctx.Done()
		d.Stop() // Ensure cleanup is called when context is cancelled
	}()

	return d.ctx.Err()
}

func (d *Node) Stop() error {
	d.stopOnce.Do(func() {
		d.workerMu.Lock()
		d.stopping = true
		d.workerMu.Unlock()
		d.holePunch.stop()
		if d.cancel != nil {
			d.cancel()
		}
		// Abort network I/O before route/native teardown, which may itself
		// need to wait for a platform callback or a stream handler to finish.
		if d.RoutingTable != nil {
			d.stopErr = errors.Join(d.stopErr, d.RoutingTable.Close())
		}
		if d.RoutingTable != nil {
			d.stopErr = errors.Join(d.stopErr, d.RoutingTable.CloseRoutes(d.Tun))
		}
		if d.masquerade != nil {
			d.stopErr = errors.Join(d.stopErr, d.masquerade.Close())
		}
		if d.Tun != nil {
			d.stopErr = errors.Join(d.stopErr, d.Tun.Close())
		}
		if d.DHT != nil {
			d.stopErr = errors.Join(d.stopErr, d.DHT.Close())
		}
		if d.Host != nil {
			d.stopErr = errors.Join(d.stopErr, d.Host.Close())
		}
		d.workers.Wait()
		if d.RoutingTable != nil {
			d.RoutingTable.Wait()
		}
	})
	return d.stopErr
}

func (d *Node) beginWorker() bool {
	d.workerMu.Lock()
	defer d.workerMu.Unlock()
	if d.stopping {
		return false
	}
	d.workers.Add(1)
	return true
}

func (d *Node) run(fn func()) {
	if d.beginWorker() {
		go func() {
			defer d.workers.Done()
			fn()
		}()
	}
}

func (d *Node) ApplyRouteFilter(ignoredSubnets []string, acceptExitNode bool) error {
	if d.RoutingTable == nil {
		return fmt.Errorf("VPN routing is not initialized")
	}
	return d.RoutingTable.ApplyRouteFilter(ignoredSubnets, acceptExitNode, d.Tun)
}
