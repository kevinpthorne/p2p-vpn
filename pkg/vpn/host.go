package vpn

import (
	"context"
	"errors"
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
	"github.com/libp2p/go-libp2p/p2p/protocol/holepunch"
	"github.com/multiformats/go-multiaddr"
)

func MakeHost(ctx context.Context, mode string, privKey crypto.PrivKey, relayAddrs []string, port int, clusterID string, allowedPeers []peer.ID, relayMaxReservations, relayMaxReservationsPerIP, relayMaxReservationsPerASN, autorelayBackoff, autorelayBootDelay, autorelayMinCandidates int, extDNS string, networkOptions *HostNetworkOptions, holePunchTracer holepunch.EventTracer) (host.Host, *dht.IpfsDHT, error) {
	listenIP := "0.0.0.0"
	if networkOptions != nil && networkOptions.ListenIP != "" {
		listenIP = networkOptions.ListenIP
	}
	listenAddrs := []string{
		fmt.Sprintf("/ip4/%s/tcp/%d", listenIP, port),
		fmt.Sprintf("/ip4/%s/udp/%d/quic-v1", listenIP, port),
	}
	if networkOptions != nil && networkOptions.SocketControl != nil && listenIP != "127.0.0.1" {
		// A physical-interface-bound socket cannot receive loopback traffic.
		// Keep local peers local using independently protected/exempt sockets.
		listenAddrs = append(listenAddrs, "/ip4/127.0.0.1/tcp/0", "/ip4/127.0.0.1/udp/0/quic-v1")
	}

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
		libp2p.ListenAddrStrings(listenAddrs...),
	}
	transportOpts, finishProtection, err := hostTransportOptions(networkOptions)
	if err != nil {
		return nil, nil, err
	}
	opts = append(opts, transportOpts...)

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
		var holePunchOptions []holepunch.Option
		if holePunchTracer != nil {
			holePunchOptions = append(holePunchOptions, holepunch.WithTracer(holePunchTracer))
		}
		opts = append(opts,
			libp2p.ForceReachabilityPrivate(),
			libp2p.EnableAutoRelayWithStaticRelays(bootstrapPeers,
				autorelay.WithBackoff(time.Duration(autorelayBackoff)*time.Second),
				autorelay.WithBootDelay(time.Duration(autorelayBootDelay)*time.Second),
				autorelay.WithMinCandidates(autorelayMinCandidates),
				autorelay.WithMinInterval(10*time.Second)),
			libp2p.EnableHolePunching(holePunchOptions...),
		)
	}

	if len(allowedPeers) > 0 {
		gater := NewWhitelistConnectionGater(allowedPeers)
		opts = append(opts, libp2p.ConnectionGater(gater))
		log.Printf("🔒 Connection Gater enabled with %d allowed peers", len(allowedPeers))
	}

	h, err := libp2p.New(opts...)
	protectionErr := finishProtection()
	if err != nil || protectionErr != nil {
		if h != nil {
			return nil, nil, errors.Join(err, protectionErr, h.Close())
		}
		return nil, nil, errors.Join(err, protectionErr)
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

	if err != nil {
		return nil, nil, errors.Join(err, h.Close())
	}
	return h, kademliaDHT, nil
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
