package vpn

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/kevinpthorne/p2p-vpn/pkg/pki"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/multiformats/go-multiaddr"
)

type observedRoutes struct {
	mu            sync.Mutex
	adds, deletes map[string]int
}

func newObservedRoutes() *observedRoutes {
	return &observedRoutes{adds: map[string]int{}, deletes: map[string]int{}}
}
func (r *observedRoutes) OnConfigure(string) error { return nil }
func (r *observedRoutes) OnAddRoute(s string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.adds[s]++
	return nil
}
func (r *observedRoutes) OnDeleteRoute(s string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.deletes[s]++
	return nil
}
func (r *observedRoutes) count(s string) (int, int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.adds[s], r.deletes[s]
}

func TestClientDefaultNoAdvertise(t *testing.T) {
	oldRoot, err := GetDataDir()
	if err != nil {
		t.Fatal(err)
	}
	oldCipher, oldSalt, oldSeq := dataAEAD, nonceSalt, nonceSeq
	oldCA, oldSignature := pki.CAPubKey, pki.NodeSignature
	SetDataDir(t.TempDir())
	t.Cleanup(func() {
		SetDataDir(oldRoot)
		dataAEAD, nonceSalt, nonceSeq = oldCipher, oldSalt, oldSeq
		pki.CAPubKey, pki.NodeSignature = oldCA, oldSignature
	})
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	makeNode := func(name, ip, advertise string) (*Node, *ChannelTun, *observedRoutes) {
		t.Helper()
		key, _, err := crypto.GenerateEd25519Key(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := crypto.MarshalPrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		routes := newObservedRoutes()
		tun := NewChannelTun(name, routes)
		node := NewNode(NodeConfig{Mode: "endpoint", ClusterID: "client-policy-test", TunIP: ip, Advertise: advertise, CustomTun: tun, IdentityPath: name + ".key", IdentityKeyContent: base64.StdEncoding.EncodeToString(raw), DataKeyContent: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"})
		if err := node.Start(ctx); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := node.Stop(); err != nil {
				t.Error(err)
			}
		})
		return node, tun, routes
	}
	gateway, gatewayTun, _ := makeNode("gateway", "10.200.0.1/24", "10.100.1.0/24,0.0.0.0/0")
	client, clientTun, clientRoutes := makeNode("client", "10.200.0.2/24", "")
	var addrs []multiaddr.Multiaddr
	for _, addr := range gateway.Host.Addrs() {
		if len(addr.String()) >= 15 && bytes.HasPrefix([]byte(addr.String()), []byte("/ip4/127.0.0.1/tcp/")) {
			addrs = append(addrs, addr)
		}
	}
	if len(addrs) == 0 {
		t.Fatal("gateway has no loopback TCP listener")
	}
	if err := client.Host.Connect(ctx, peer.AddrInfo{ID: gateway.Host.ID(), Addrs: addrs}); err != nil {
		t.Fatal(err)
	}
	waitFor := func(label string, predicate func() bool) {
		t.Helper()
		deadline := time.NewTimer(5 * time.Second)
		defer deadline.Stop()
		tick := time.NewTicker(10 * time.Millisecond)
		defer tick.Stop()
		for {
			if predicate() {
				return
			}
			select {
			case <-deadline.C:
				t.Fatal("deadline: " + label)
			case <-tick.C:
			}
		}
	}
	waitFor("symmetric handshake", func() bool {
		return client.RoutingTable.HasPeer(gateway.Host.ID()) && gateway.RoutingTable.HasPeer(client.Host.ID())
	})
	gateway.RoutingTable.Mu.RLock()
	adCount := len(gateway.RoutingTable.PeerInfo[client.Host.ID()].Subnets)
	gateway.RoutingTable.Mu.RUnlock()
	if adCount != 0 {
		t.Fatalf("client advertised %d subnets", adCount)
	}
	if pid, ok := gateway.RoutingTable.LookupPeer(net.ParseIP("10.200.0.2")); !ok || pid != client.Host.ID() {
		t.Fatal("client mesh VIP not routable")
	}
	client.RoutingTable.Mu.RLock()
	info := client.RoutingTable.PeerInfo[gateway.Host.ID()]
	ads, accepted := append([]string(nil), info.Subnets...), append([]string(nil), info.AcceptedSubnets...)
	client.RoutingTable.Mu.RUnlock()
	if len(ads) != 2 || len(accepted) != 1 || accepted[0] != "10.100.1.0/24" {
		t.Fatalf("advertised=%v accepted=%v", ads, accepted)
	}
	if _, ok := client.RoutingTable.LookupPeer(net.ParseIP("8.8.8.8")); ok {
		t.Fatal("exit route forwarded without consent")
	}
	packet := MakeMockUDPPacket(net.ParseIP("10.200.0.2"), net.ParseIP("10.100.1.25"), []byte("client-to-gateway-identifiable"))
	if err := clientTun.WritePacket(packet); err != nil {
		t.Fatal(err)
	}
	readPacket := func(tun *ChannelTun, want []byte) {
		t.Helper()
		done := make(chan error, 1)
		go func() {
			got, err := tun.ReadPacket()
			if err == nil && !bytes.Equal(got, want) {
				err = fmt.Errorf("packet mismatch: got %x want %x", got, want)
			}
			done <- err
		}()
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("packet delivery timeout")
		}
	}
	readPacket(gatewayTun, packet)
	reply := MakeMockUDPPacket(net.ParseIP("10.100.1.25"), net.ParseIP("10.200.0.2"), []byte("gateway-to-client-identifiable"))
	if err := gatewayTun.WritePacket(reply); err != nil {
		t.Fatal(err)
	}
	readPacket(clientTun, reply)
	if err := client.ApplyRouteFilter(nil, true); err != nil {
		t.Fatal(err)
	}
	if adds, _ := clientRoutes.count("0.0.0.0/0"); adds != 1 {
		t.Fatalf("logical exit adds %d", adds)
	}
	if pid, ok := client.RoutingTable.LookupPeer(net.ParseIP("8.8.8.8")); !ok || pid != gateway.Host.ID() {
		t.Fatal("enabled exit route not forwarded")
	}
	if err := client.ApplyRouteFilter([]string{"10.100.1.99/24"}, true); err != nil {
		t.Fatal(err)
	}
	if _, deletes := clientRoutes.count("10.100.1.0/24"); deletes != 1 {
		t.Fatalf("ignored subnet removals %d", deletes)
	}
	if pid, ok := client.RoutingTable.LookupPeer(net.ParseIP("10.200.0.1")); !ok || pid != gateway.Host.ID() {
		t.Fatal("policy removed exact mesh VIP")
	}
	if err := client.ApplyRouteFilter([]string{"10.100.1.0/24"}, false); err != nil {
		t.Fatal(err)
	}
	if _, ok := client.RoutingTable.LookupPeer(net.ParseIP("10.100.1.25")); ok {
		t.Fatal("ignored route still forwarded after exit disabled")
	}
}

func TestConfiguredRelayHandshake(t *testing.T) {
	oldRoot, err := GetDataDir()
	if err != nil {
		t.Fatal(err)
	}
	oldCipher, oldSalt, oldSeq := dataAEAD, nonceSalt, nonceSeq
	oldCA, oldSignature := pki.CAPubKey, pki.NodeSignature
	SetDataDir(t.TempDir())
	t.Cleanup(func() {
		SetDataDir(oldRoot)
		dataAEAD, nonceSalt, nonceSeq = oldCipher, oldSalt, oldSeq
		pki.CAPubKey, pki.NodeSignature = oldCA, oldSignature
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	start := func(cfg NodeConfig) *Node {
		t.Helper()
		key, _, err := crypto.GenerateEd25519Key(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := crypto.MarshalPrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		cfg.IdentityKeyContent = base64.StdEncoding.EncodeToString(raw)
		cfg.IdentityPath = cfg.Mode + ".key"
		cfg.ClusterID = "bootstrap-regression"
		n := NewNode(cfg)
		if err := n.Start(ctx); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := n.Stop(); err != nil {
				t.Error(err)
			}
		})
		return n
	}
	relay := start(NodeConfig{Mode: "relay"})
	var relayAddress string
	for _, address := range relay.Host.Addrs() {
		if bytes.HasPrefix([]byte(address.String()), []byte("/ip4/127.0.0.1/tcp/")) {
			relayAddress = address.String() + "/p2p/" + relay.Host.ID().String()
			break
		}
	}
	if relayAddress == "" {
		t.Fatal("relay has no loopback listener")
	}
	client := start(NodeConfig{Mode: "endpoint", TunIP: "10.200.0.2/24", CustomTun: NewChannelTun("client", nil),
		DataKeyContent: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
		RelayAddrs:     []string{relayAddress}})
	deadline := time.NewTimer(3 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for !client.RoutingTable.HasPeer(relay.Host.ID()) || !relay.RoutingTable.HasPeer(client.Host.ID()) {
		select {
		case <-deadline.C:
			t.Fatal("configured relay connected before handshake handlers were ready")
		case <-tick.C:
		}
	}
	// A bootstrap address does not opt an otherwise open client into a whitelist.
	newcomer := start(NodeConfig{Mode: "endpoint", TunIP: "10.200.0.3/24", CustomTun: NewChannelTun("newcomer", nil),
		DataKeyContent: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"})
	if err := newcomer.Host.Connect(ctx, peer.AddrInfo{ID: client.Host.ID(), Addrs: client.Host.Addrs()}); err != nil {
		t.Fatalf("open bootstrapped client rejected a new mesh peer: %v", err)
	}
	for !client.RoutingTable.HasPeer(newcomer.Host.ID()) || !newcomer.RoutingTable.HasPeer(client.Host.ID()) {
		select {
		case <-deadline.C:
			t.Fatal("new mesh peer did not complete its VPN handshake")
		case <-tick.C:
		}
	}
}
