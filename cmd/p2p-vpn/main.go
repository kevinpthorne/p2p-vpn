package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"github.com/kevinpthorne/p2p-vpn/pkg/api"
	"github.com/kevinpthorne/p2p-vpn/pkg/pki"
	"github.com/kevinpthorne/p2p-vpn/pkg/vpn"
	"github.com/libp2p/go-libp2p/core/peer"
)

func getEnv(key, defaultValue string) string {
	if val, ok := os.LookupEnv(key); ok {
		return val
	}
	return defaultValue
}

func getEnvBool(key string, defaultValue bool) bool {
	if val, ok := os.LookupEnv(key); ok {
		return val == "true" || val == "1"
	}
	return defaultValue
}

func getEnvInt(key string, defaultValue int) int {
	if val, ok := os.LookupEnv(key); ok {
		if parsed, err := strconv.Atoi(val); err == nil {
			return parsed
		}
	}
	return defaultValue
}

func main() {
	// --- CLI Flags & Environment Overrides ---
	modeFlag := flag.String("mode", getEnv("P2P_VPN_MODE", "endpoint"), "Operational mode: 'relay', 'endpoint', 'ca-keygen', 'ca-sign', or 'ca-verify'")
	portFlag := flag.Int("port", 0, "Listening port (Default: 4001 for relay, 0/ephemeral for endpoint)")
	identityPathFlag := flag.String("identity", getEnv("P2P_VPN_IDENTITY", ""), "Path to identity file (Defaults: identity-<mode>.key)")
	clusterIDFlag := flag.String("cluster", getEnv("P2P_VPN_CLUSTER", "my-k8s-cluster"), "The cluster ID string for rendezvous")
	relayAddrsFlag := flag.String("relays", getEnv("P2P_VPN_RELAYS", ""), "Comma-separated multiaddrs of bootstrap relays")
	dataKeyPathFlag := flag.String("datakey", getEnv("P2P_VPN_DATAKEY", ""), "Path to hex-encoded 32-byte AES data key file")
	tunIPFlag := flag.String("tun-ip", getEnv("P2P_VPN_TUN_IP", ""), "Virtual TUN interface IP/CIDR (e.g. 10.200.0.1/24)")
	advertiseFlag := flag.String("advertise", getEnv("P2P_VPN_ADVERTISE", ""), "Comma-separated subnets to advertise (e.g. 10.100.1.0/24)")
	masqueradeFlag := flag.Bool("masquerade", getEnvBool("P2P_VPN_MASQUERADE", false), "Masquerade VPN-forwarded traffic to advertised IPv4 subnets (Linux endpoints only; does not enable IP forwarding)")
	extDNSFlag := flag.String("ext-dns", getEnv("P2P_VPN_EXT_DNS", ""), "External DNS name to advertise in logs (e.g. relay.example.org)")
	dryRunFlag := flag.Bool("dry-run", getEnvBool("P2P_VPN_DRY_RUN", false), "Run with dry-run/mock TUN interface")
	allowedPeersFlag := flag.String("allowed-peers", getEnv("P2P_VPN_ALLOWED_PEERS", ""), "Path to file containing allowed Peer IDs (one per line) for Connection Gater")
	caKeyPathFlag := flag.String("ca-key", getEnv("P2P_VPN_CA_KEY", ""), "Path to the PEM-encoded CA public key file")
	nodeSigPathFlag := flag.String("node-sig", getEnv("P2P_VPN_NODE_SIG", ""), "Path to this node's PEM-encoded signature file")
	relayMaxResFlag := flag.Int("relay-max-reservations", getEnvInt("P2P_VPN_RELAY_MAX_RES", 128), "Max total endpoints the relay will support")
	relayMaxResPerIPFlag := flag.Int("relay-max-reservations-per-ip", getEnvInt("P2P_VPN_RELAY_MAX_RES_PER_IP", 8), "Max endpoints per IP the relay will support")
	relayMaxResPerASNFlag := flag.Int("relay-max-reservations-per-asn", getEnvInt("P2P_VPN_RELAY_MAX_RES_PER_ASN", 32), "Max endpoints per ASN the relay will support")
	autorelayBackoffFlag := flag.Int("autorelay-backoff", getEnvInt("P2P_VPN_AUTORELAY_BACKOFF", 15), "AutoRelay backoff time in seconds")
	autorelayBootDelayFlag := flag.Int("autorelay-boot-delay", getEnvInt("P2P_VPN_AUTORELAY_BOOT_DELAY", 5), "AutoRelay boot delay in seconds")
	autorelayMinCandidatesFlag := flag.Int("autorelay-min-candidates", getEnvInt("P2P_VPN_AUTORELAY_MIN_CANDIDATES", 4), "AutoRelay minimum candidates")
	caKeyPrivPathFlag := flag.String("ca-key-priv", "", "Path to the CA's PEM-encoded private key file (for ca-sign mode)")
	peerIDFlag := flag.String("peer", "", "Target Peer ID to sign (for ca-sign mode)")
	signIPFlag := flag.String("sign-ip", "", "Virtual IP/CIDR to bind to the signature (optional)")
	disableIPAuthFlag := flag.Bool("disable-ip-auth", getEnvBool("P2P_VPN_DISABLE_IP_AUTH", false), "Disable IP authentication in CA signatures (allows routes for any valid PeerID signature - for backwards compatibility)")
	sigPathFlag := flag.String("sig", "", "Path to the signature file to verify (for ca-verify mode)")
	printPeerIDFlag := flag.Bool("print-peer-id", false, "Print the Peer ID of the identity key and exit")
	guiFlag := flag.Bool("gui", false, "Start built-in web dashboard client interface")
	guiPortFlag := flag.Int("gui-port", 4040, "Listening port for the built-in web dashboard")
	guiHostFlag := flag.String("gui-host", getEnv("P2P_VPN_GUI_HOST", "0.0.0.0"), "Listening host for the built-in web dashboard")
	disableGuiFlag := flag.Bool("disable-gui", getEnvBool("P2P_VPN_DISABLE_GUI", false), "Disable the built-in web dashboard client interface")
	guiCertFlag := flag.String("gui-cert", getEnv("P2P_VPN_GUI_CERT", ""), "Path to the SSL/TLS certificate file for the GUI server")
	guiKeyFlag := flag.String("gui-key", getEnv("P2P_VPN_GUI_KEY", ""), "Path to the SSL/TLS private key file for the GUI server")
	dataDirFlag := flag.String("data-dir", getEnv("P2P_VPN_DATA_DIR", ""), "Private data directory (default: $HOME/.config/p2p-vpn)")
	noBrowserFlag := flag.Bool("no-browser", false, "Do not open the dashboard in a browser")
	flag.Parse()
	vpn.SetDataDir(*dataDirFlag)

	srv := api.NewServer()

	if *guiFlag {
		err := runPlatformService(func(ctx context.Context, ready func()) error {
			if err := srv.Start(*guiHostFlag, *guiPortFlag, *guiCertFlag, *guiKeyFlag, !*noBrowserFlag); err != nil {
				return err
			}
			ready()
			return waitForShutdown(ctx, srv, true)
		})
		if err != nil {
			log.Fatal(err)
		}
		return
	}

	if *printPeerIDFlag {
		identityPath, err := vpn.ResolveKeyPath(*identityPathFlag, fmt.Sprintf("identity-%s.key", *modeFlag))
		if err != nil {
			log.Fatalf("❌ FATAL: Failed to resolve identity key: %v", err)
		}
		privKey, err := vpn.GetIdentity(identityPath)
		if err != nil {
			log.Fatalf("❌ FATAL: Failed to manage identity key: %v", err)
		}
		pid, err := peer.IDFromPrivateKey(privKey)
		if err != nil {
			log.Fatalf("❌ FATAL: Failed to extract Peer ID: %v", err)
		}
		fmt.Println(pid.String())
		return
	}

	// --- Standalone PKI / CA Utility Modes ---
	if *modeFlag == "ca-keygen" {
		log.Println("🔑 Generating ML-DSA-87 CA key pair...")
		pk, sk, err := mldsa87.GenerateKey(rand.Reader)
		if err != nil {
			log.Fatalf("❌ FATAL: Failed to generate CA key: %v", err)
		}

		pkPEM := pem.EncodeToMemory(&pem.Block{
			Type:  "ML-DSA-87 PUBLIC KEY",
			Bytes: pk.Bytes(),
		})
		skPEM := pem.EncodeToMemory(&pem.Block{
			Type:  "ML-DSA-87 PRIVATE KEY",
			Bytes: sk.Bytes(),
		})

		if err := os.WriteFile("ca.pub", pkPEM, 0644); err != nil {
			log.Fatalf("❌ FATAL: Failed to write ca.pub: %v", err)
		}
		if err := os.WriteFile("ca.key", skPEM, 0600); err != nil {
			log.Fatalf("❌ FATAL: Failed to write ca.key: %v", err)
		}

		log.Println("✅ CA Keys successfully written to ca.pub and ca.key!")
		return
	}

	if *modeFlag == "ca-sign" {
		if *caKeyPrivPathFlag == "" {
			log.Fatalf("❌ FATAL: ca-sign mode requires the CA private key path (-ca-key-priv)")
		}
		if *peerIDFlag == "" {
			log.Fatalf("❌ FATAL: ca-sign mode requires the target Peer ID to sign (-peer)")
		}

		targetPeerID, err := peer.Decode(*peerIDFlag)
		if err != nil {
			log.Fatalf("❌ FATAL: Invalid target Peer ID: %v", err)
		}

		skPEM, err := os.ReadFile(*caKeyPrivPathFlag)
		if err != nil {
			log.Fatalf("❌ FATAL: Failed to read CA private key file: %v", err)
		}
		block, _ := pem.Decode(skPEM)
		var skBytes []byte
		if block == nil || block.Type != "ML-DSA-87 PRIVATE KEY" {
			str := strings.TrimSpace(string(skPEM))
			if hb, err := hex.DecodeString(str); err == nil {
				skBytes = hb
			} else {
				skBytes = skPEM
			}
		} else {
			skBytes = block.Bytes
		}

		sk := new(mldsa87.PrivateKey)
		if err := sk.UnmarshalBinary(skBytes); err != nil {
			log.Fatalf("❌ FATAL: Invalid CA private key format: %v", err)
		}

		ctxBytes := []byte("p2p-vpn-auth")

		// 1. Generate Base Signature
		baseSigBytes := make([]byte, mldsa87.SignatureSize)
		if err = mldsa87.SignTo(sk, []byte(targetPeerID.String()), ctxBytes, true, baseSigBytes); err != nil {
			log.Fatalf("❌ FATAL: Failed to sign base Peer ID: %v", err)
		}
		sigPEM := pem.EncodeToMemory(&pem.Block{
			Type:  "ML-DSA-87 SIGNATURE",
			Bytes: baseSigBytes,
		})

		// 2. Generate Routing Signature if IP provided
		if *signIPFlag != "" {
			routingMsg := []byte(fmt.Sprintf("%s|%s", targetPeerID.String(), *signIPFlag))
			routingSigBytes := make([]byte, mldsa87.SignatureSize)
			if err = mldsa87.SignTo(sk, routingMsg, ctxBytes, true, routingSigBytes); err != nil {
				log.Fatalf("❌ FATAL: Failed to sign routing info: %v", err)
			}
			routingPEM := pem.EncodeToMemory(&pem.Block{
				Type:  "ML-DSA-87 ROUTING SIGNATURE",
				Bytes: routingSigBytes,
			})
			sigPEM = append(sigPEM, routingPEM...)
		}

		sigFileName := fmt.Sprintf("%s.sig", targetPeerID.String())
		if err := os.WriteFile(sigFileName, sigPEM, 0644); err == nil {
			log.Printf("✅ Signature successfully written to %s", sigFileName)
		}
		fmt.Println(string(sigPEM))
		return
	}

	if *modeFlag == "ca-verify" {
		if *caKeyPathFlag == "" {
			log.Fatalf("❌ FATAL: ca-verify mode requires the CA public key path (-ca-key)")
		}
		if *peerIDFlag == "" {
			log.Fatalf("❌ FATAL: ca-verify mode requires the target Peer ID (-peer)")
		}
		if *sigPathFlag == "" {
			log.Fatalf("❌ FATAL: ca-verify mode requires the signature file path (-sig)")
		}

		pk, err := pki.ReadPublicKeyBytes(*caKeyPathFlag)
		if err != nil {
			log.Fatalf("❌ FATAL: Failed to read/parse CA public key: %v", err)
		}
		sigPEM, err := os.ReadFile(*sigPathFlag)
		if err != nil {
			log.Fatalf("❌ FATAL: Failed to read signature file: %v", err)
		}
		sigBytes, err := pki.DecodeSignaturePEM(sigPEM)
		if err != nil {
			log.Fatalf("❌ FATAL: Failed to decode signature: %v", err)
		}

		targetPeerID, err := peer.Decode(*peerIDFlag)
		if err != nil {
			log.Fatalf("❌ FATAL: Invalid Peer ID: %v", err)
		}

		var msg []byte
		if *signIPFlag != "" {
			msg = []byte(fmt.Sprintf("%s|%s", targetPeerID.String(), *signIPFlag))
		} else {
			msg = []byte(targetPeerID.String())
		}

		valid := mldsa87.Verify(pk, msg, []byte("p2p-vpn-auth"), sigBytes)
		if valid {
			log.Println("✅ Success: Signature is VALID for this Peer ID!")
		} else {
			log.Println("❌ FAILED: Signature is INVALID for this Peer ID!")
			os.Exit(1)
		}
		return
	}

	// Parse PORT env fallback if flag was 0
	finalPort := *portFlag
	if finalPort == 0 {
		if envPortStr, ok := os.LookupEnv("P2P_VPN_PORT"); ok {
			if parsedPort, err := strconv.Atoi(envPortStr); err == nil {
				finalPort = parsedPort
			}
		}
	}
	if finalPort == 0 && *modeFlag == "relay" {
		finalPort = 4001
	}

	identityPath := *identityPathFlag
	if identityPath == "" {
		identityPath = fmt.Sprintf("identity-%s.key", *modeFlag)
	}

	if !*disableGuiFlag {
		if err := srv.Start(*guiHostFlag, *guiPortFlag, *guiCertFlag, *guiKeyFlag, false); err != nil {
			log.Fatal(err)
		}
	}

	// 1. Build NodeConfig from flags
	cfg := vpn.NodeConfig{
		Mode:                       *modeFlag,
		ClusterID:                  *clusterIDFlag,
		Port:                       finalPort,
		TunIP:                      *tunIPFlag,
		Advertise:                  *advertiseFlag,
		Masquerade:                 *masqueradeFlag,
		RelayMaxReservations:       *relayMaxResFlag,
		RelayMaxReservationsPerIP:  *relayMaxResPerIPFlag,
		RelayMaxReservationsPerASN: *relayMaxResPerASNFlag,
		AutoRelayBackoff:           *autorelayBackoffFlag,
		AutoRelayBootDelay:         *autorelayBootDelayFlag,
		AutoRelayMinCandidates:     *autorelayMinCandidatesFlag,
		DryRun:                     *dryRunFlag,
		IdentityPath:               identityPath,
		CaKeyPath:                  *caKeyPathFlag,
		NodeSigContent:             *nodeSigPathFlag,
		AllowedPeersPath:           *allowedPeersFlag,
		DisableIPAuth:              *disableIPAuthFlag,
		ExtDNS:                     *extDNSFlag,
		DataKeyPath:                *dataKeyPathFlag,
	}
	if *relayAddrsFlag != "" {
		cfg.RelayAddrs = strings.Split(*relayAddrsFlag, ",")
	}

	profile := api.Profile{
		ID:                         "cli",
		Name:                       "CLI Session",
		Mode:                       *modeFlag,
		ClusterID:                  *clusterIDFlag,
		Port:                       finalPort,
		TunIP:                      *tunIPFlag,
		Advertise:                  *advertiseFlag,
		Masquerade:                 *masqueradeFlag,
		RelayMaxReservations:       *relayMaxResFlag,
		RelayMaxReservationsPerIP:  *relayMaxResPerIPFlag,
		RelayMaxReservationsPerASN: *relayMaxResPerASNFlag,
		AutoRelayBackoff:           *autorelayBackoffFlag,
		AutoRelayBootDelay:         *autorelayBootDelayFlag,
		AutoRelayMinCandidates:     *autorelayMinCandidatesFlag,
		DryRun:                     *dryRunFlag,
		IdentityPath:               identityPath,
		CaKeyPath:                  *caKeyPathFlag,
		NodeSigContent:             *nodeSigPathFlag,
		AllowedPeersPath:           *allowedPeersFlag,
		RelayAddrs:                 cfg.RelayAddrs,
		DisableIPAuth:              *disableIPAuthFlag,
		ExtDNS:                     *extDNSFlag,
		DataKey:                    *dataKeyPathFlag,
	}
	if err := srv.StartNode(context.Background(), profile, cfg); err != nil {
		_ = srv.Stop()
		log.Fatalf("failed to start VPN: %v", err)
	}
	node := srv.CurrentNode()

	// 4. Interactive console injection loop for mock testing
	if *dryRunFlag && *modeFlag == "endpoint" {
		go func() {
			scanner := bufio.NewScanner(os.Stdin)
			log.Println("💬 Interactive Chat Enabled: Type a message and press Enter to send a mock packet over the VPN!")
			for scanner.Scan() {
				text := scanner.Text()
				if text == "" {
					continue
				}

				node.RoutingTable.Mu.RLock()
				if len(node.RoutingTable.PeerInfo) == 0 {
					log.Println("⚠️ Cannot send packet: no remote peers discovered yet.")
					node.RoutingTable.Mu.RUnlock()
					continue
				}

				var targetVirtualIP string
				for _, routes := range node.RoutingTable.PeerInfo {
					targetVirtualIP = routes.VirtualIP
					break
				}
				node.RoutingTable.Mu.RUnlock()

				localIP, _, _ := net.ParseCIDR(*tunIPFlag)
				remoteIP, _, _ := net.ParseCIDR(targetVirtualIP)

				if localIP == nil || remoteIP == nil {
					log.Println("⚠️ Invalid local or remote IPs.")
					continue
				}

				pkt := vpn.MakeMockUDPPacket(localIP, remoteIP, []byte(text))
				if mock, ok := node.Tun.(*vpn.MockTun); ok {
					log.Printf("🚀 Injecting mock UDP packet (src: %s, dev-tun, dst: %s, payload: %q)", localIP, remoteIP, text)
					mock.InjectPacket(pkt)
				}
			}
		}()
	}

	if err := waitForShutdown(context.Background(), srv, !*disableGuiFlag); err != nil {
		log.Printf("shutdown: %v", err)
	}
	log.Println("🛑 Shutdown complete.")
}

func waitForShutdown(parent context.Context, srv *api.Server, listening bool) error {
	ctx, cancel := signal.NotifyContext(parent, syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	var done chan error
	if listening {
		done = make(chan error, 1)
		go func() { done <- srv.Wait() }()
	}
	var err error
	select {
	case <-ctx.Done():
	case err = <-done:
	}
	return errors.Join(err, srv.Stop())
}
