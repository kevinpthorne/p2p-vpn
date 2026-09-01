package vpn

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/kevinpthorne/p2p-vpn/pkg/identity"
	"github.com/libp2p/go-libp2p"
	dht "github.com/libp2p/go-libp2p-kad-dht"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/p2p/host/autorelay"
	"github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/relay"
	"github.com/multiformats/go-multiaddr"
)

func MakeHost(ctx context.Context, mode string, privKey crypto.PrivKey, relayAddrs []string, port int, clusterID string, allowedPeers []peer.ID, relayMaxReservations, relayMaxReservationsPerIP, relayMaxReservationsPerASN, autorelayBackoff, autorelayBootDelay, autorelayMinCandidates int, extDNS string) (host.Host, *dht.IpfsDHT, error) {
	tcpListen := fmt.Sprintf("/ip4/0.0.0.0/tcp/%d", port)
	udpListen := fmt.Sprintf("/ip4/0.0.0.0/udp/%d/quic-v1", port)

	var bootstrapPeers []peer.AddrInfo
	for _, addrStr := range relayAddrs {
		if addrStr == "" {
			continue
		}
		ma, err := multiaddr.NewMultiaddr(addrStr)
		if err == nil {
			pi, err := peer.AddrInfoFromP2pAddr(ma)
			if err == nil {
				bootstrapPeers = append(bootstrapPeers, *pi)
			}
		}
	}

	opts := []libp2p.Option{
		libp2p.Identity(privKey),
		libp2p.ListenAddrStrings(tcpListen, udpListen),
	}

	if extDNS != "" {
		dnsTCPStr := fmt.Sprintf("/dns/%s/tcp/%d", extDNS, port)
		dnsQUICStr := fmt.Sprintf("/dns/%s/udp/%d/quic-v1", extDNS, port)

		var extAddrs []multiaddr.Multiaddr
		if ma, err := multiaddr.NewMultiaddr(dnsTCPStr); err == nil {
			extAddrs = append(extAddrs, ma)
		}
		if ma, err := multiaddr.NewMultiaddr(dnsQUICStr); err == nil {
			extAddrs = append(extAddrs, ma)
		}

		if len(extAddrs) > 0 {
			addrsFactory := func(addrs []multiaddr.Multiaddr) []multiaddr.Multiaddr {
				return append(addrs, extAddrs...)
			}
			opts = append(opts, libp2p.AddrsFactory(addrsFactory))
		}
	}

	if mode == "relay" {
		resources := relay.DefaultResources()
		resources.Limit = nil // Disable data caps and duration limits on relayed connections
		if relayMaxReservations > 0 {
			resources.MaxReservations = relayMaxReservations
		}
		if relayMaxReservationsPerIP > 0 {
			resources.MaxReservationsPerIP = relayMaxReservationsPerIP
		}
		if relayMaxReservationsPerASN > 0 {
			resources.MaxReservationsPerASN = relayMaxReservationsPerASN
		}
		opts = append(opts,
			libp2p.ForceReachabilityPublic(),
			libp2p.EnableRelayService(relay.WithResources(resources)),
			libp2p.EnableNATService(),
		)
	} else {
		if autorelayBackoff <= 0 {
			autorelayBackoff = 15
		}
		if autorelayBootDelay <= 0 {
			autorelayBootDelay = 5
		}
		if autorelayMinCandidates <= 0 {
			autorelayMinCandidates = 4
		}
		opts = append(opts,
			libp2p.ForceReachabilityPrivate(),
			libp2p.EnableAutoRelayWithStaticRelays(bootstrapPeers,
				autorelay.WithBackoff(time.Duration(autorelayBackoff)*time.Second),
				autorelay.WithBootDelay(time.Duration(autorelayBootDelay)*time.Second),
				autorelay.WithMinCandidates(autorelayMinCandidates),
				autorelay.WithMinInterval(10*time.Second)),
			libp2p.EnableHolePunching(),
		)
	}

	if len(allowedPeers) > 0 {
		gater := NewWhitelistConnectionGater(allowedPeers)
		opts = append(opts, libp2p.ConnectionGater(gater))
		log.Printf("🔒 Connection Gater enabled with %d allowed peers", len(allowedPeers))
	}

	h, err := libp2p.New(opts...)
	if err != nil {
		return nil, nil, err
	}

	dhtMode := dht.Mode(dht.ModeClient)
	if mode == "relay" {
		dhtMode = dht.Mode(dht.ModeServer)
	}

	kademliaDHT, err := dht.New(ctx, h,
		dhtMode,
		dht.ProtocolPrefix(protocolPrefixForCluster(clusterID)),
		dht.BootstrapPeers(bootstrapPeers...),
	)

	return h, kademliaDHT, err
}

func GetIdentity(path string) (crypto.PrivKey, error) {
	tpmProvider := identity.NewTPMProvider()
	if tpmPriv, err := tpmProvider.GetIdentity(); err == nil {
		log.Printf("🔒 Using hardware-backed TPM identity")
		return tpmPriv, nil
	} else {
		log.Printf("⚠️ TPM identity unavailable (%v).", err)
	}

	seProvider := identity.NewSecureEnclaveProvider()
	if sePriv, err := seProvider.GetIdentity(); err == nil {
		log.Printf("🔒 Using hardware-backed Secure Enclave identity")
		return sePriv, nil
	} else {
		log.Printf("⚠️ Secure Enclave identity unavailable (%v). Falling back to file-based identity.", err)
	}

	fileProvider := identity.NewFileProvider(path)
	return fileProvider.GetIdentity()
}

func ConnectToPeer(ctx context.Context, h host.Host, target string) {
	ma, err := multiaddr.NewMultiaddr(target)
	if err != nil {
		log.Printf("⚠️ Invalid bootstrap address %q: %v", target, err)
		return
	}
	info, err := peer.AddrInfoFromP2pAddr(ma)
	if err != nil {
		log.Printf("⚠️ Invalid peer info for %q: %v", target, err)
		return
	}
	if err := h.Connect(ctx, *info); err != nil {
		log.Printf("❌ Failed to dial Bootstrap/Relay %s: %v", info.ID, err)
	} else {
		log.Printf("✅ Connected to Bootstrap/Relay %s", info.ID)
	}
}
