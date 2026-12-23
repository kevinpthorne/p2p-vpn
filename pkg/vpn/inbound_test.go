package vpn

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/kevinpthorne/p2p-vpn/pkg/pki"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
)

func inboundTestPacket(destination string) []byte {
	return MakeMockUDPPacket(net.ParseIP("10.200.0.2"), net.ParseIP(destination), []byte("inbound-policy"))
}

func TestInboundPolicy(t *testing.T) {
	policy, err := newInboundPolicy("10.200.0.1/24", []string{"172.24.1.81/28", "192.0.2.50/32"})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		destination string
		allowed     bool
	}{
		{"10.200.0.1", true},
		{"10.200.0.2", false},
		{"172.24.1.79", false},
		{"172.24.1.80", true},
		{"172.24.1.81", true},
		{"172.24.1.94", true},
		{"172.24.1.95", true},
		{"172.24.1.96", false},
		{"172.24.1.100", false},
		{"192.0.2.49", false},
		{"192.0.2.50", true},
		{"192.0.2.51", false},
	} {
		t.Run(tc.destination, func(t *testing.T) {
			if got := policy.allows(inboundTestPacket(tc.destination)); got != tc.allowed {
				t.Fatalf("allows(%s) = %t, want %t", tc.destination, got, tc.allowed)
			}
		})
	}
	t.Run("client", func(t *testing.T) {
		client, err := newInboundPolicy("10.200.0.1/24", nil)
		if err != nil {
			t.Fatal(err)
		}
		if !client.allows(inboundTestPacket("10.200.0.1")) || client.allows(inboundTestPacket("172.24.1.81")) || client.allows(inboundTestPacket("10.200.0.2")) {
			t.Fatal("client must allow only its exact mesh IP")
		}
	})
	t.Run("exit", func(t *testing.T) {
		exit, err := newInboundPolicy("10.200.0.1/24", []string{"0.0.0.0/0"})
		if err != nil {
			t.Fatal(err)
		}
		if !exit.allows(inboundTestPacket("8.8.8.8")) {
			t.Fatal("explicit exit advertisement must allow internet destinations")
		}
	})
	t.Run("unconfigured", func(t *testing.T) {
		if (inboundPolicy{}).allows(inboundTestPacket("10.200.0.1")) {
			t.Fatal("unconfigured policy must fail closed")
		}
	})
}

func TestInboundPolicyInvalidConfig(t *testing.T) {
	for _, tc := range []struct {
		virtualIP string
		subnets   []string
	}{
		{"", nil},
		{"bad", nil},
		{"::1/128", nil},
		{"10.200.0.1/24", []string{"bad"}},
		{"10.200.0.1/24", []string{"::/0"}},
	} {
		if _, err := newInboundPolicy(tc.virtualIP, tc.subnets); err == nil {
			t.Errorf("accepted invalid config: %+v", tc)
		}
	}
}

func TestInboundPolicyPacketValidation(t *testing.T) {
	policy, err := newInboundPolicy("10.200.0.1/24", nil)
	if err != nil {
		t.Fatal(err)
	}
	withOptions := func(options []byte) []byte {
		packet := inboundTestPacket("10.200.0.1")
		packet = append(append(append([]byte(nil), packet[:20]...), options...), packet[20:]...)
		packet[0] = 0x40 | byte((20+len(options))/4)
		binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
		return packet
	}
	for _, tc := range []struct {
		name    string
		packet  []byte
		allowed bool
	}{
		{"empty", nil, false},
		{"truncated", inboundTestPacket("10.200.0.1")[:19], false},
		{"ipv6", append([]byte{0x60}, make([]byte, 39)...), false},
		{"nop and end options", withOptions([]byte{1, 1, 0, 0}), true},
		{"record route", withOptions([]byte{7, 3, 4, 0}), true},
		{"loose source route", withOptions([]byte{131, 3, 4, 0}), false},
		{"strict source route", withOptions([]byte{137, 3, 4, 0}), false},
		{"zero option length", withOptions([]byte{7, 0, 0, 0}), false},
		{"truncated option", withOptions([]byte{7, 7, 4, 0}), false},
		{"missing option length", withOptions([]byte{1, 1, 1, 7}), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := policy.allows(tc.packet); got != tc.allowed {
				t.Fatalf("allows = %t, want %t", got, tc.allowed)
			}
		})
	}
	for _, tc := range []struct {
		name   string
		mutate func([]byte)
	}{
		{"short header", func(p []byte) { p[0] = 0x44 }},
		{"truncated header", func(p []byte) { p[0] = 0x4f }},
		{"short total length", func(p []byte) { binary.BigEndian.PutUint16(p[2:4], 20) }},
		{"long total length", func(p []byte) { binary.BigEndian.PutUint16(p[2:4], uint16(len(p)+1)) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			packet := inboundTestPacket("10.200.0.1")
			tc.mutate(packet)
			if policy.allows(packet) {
				t.Fatal("malformed packet accepted")
			}
		})
	}
	// Fragments still carry the destination and must obey the same allowlist.
	for _, destination := range []string{"10.200.0.1", "172.24.1.100"} {
		packet := inboundTestPacket(destination)
		binary.BigEndian.PutUint16(packet[6:8], 1)
		if got := policy.allows(packet); got != (destination == "10.200.0.1") {
			t.Fatalf("fragment to %s: allows = %t", destination, got)
		}
	}
}

func TestTunnelInboundDestinations(t *testing.T) {
	oldCipher, oldSalt, oldSeq := dataAEAD, nonceSalt, nonceSeq
	oldCA, oldSignature := pki.CAPubKey, pki.NodeSignature
	t.Cleanup(func() {
		dataAEAD, nonceSalt, nonceSeq = oldCipher, oldSalt, oldSeq
		pki.CAPubKey, pki.NodeSignature = oldCA, oldSignature
	})
	for _, direction := range []string{"incoming_stream", "outgoing_stream_reader"} {
		t.Run(direction, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			start := func(name, ip, advertise string) (*Node, *ChannelTun) {
				t.Helper()
				key, _, err := crypto.GenerateEd25519Key(rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				raw, err := crypto.MarshalPrivateKey(key)
				if err != nil {
					t.Fatal(err)
				}
				tun := NewChannelTun(name, nil)
				node := NewNode(NodeConfig{
					Mode: "endpoint", ClusterID: "inbound-policy-test", TunIP: ip,
					Advertise: advertise, CustomTun: tun, DataDir: t.TempDir(),
					IdentityKeyContent: base64.StdEncoding.EncodeToString(raw),
					DataKeyContent:     "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
				})
				if err := node.Start(ctx); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if err := node.Stop(); err != nil {
						t.Error(err)
					}
				})
				return node, tun
			}
			gateway, gatewayTun := start("gateway", "10.200.0.1/24", "172.24.1.80/28")
			// The peer's own broader advertisement must not widen the gateway's policy.
			client, clientTun := start("client", "10.200.0.2/24", "172.24.1.0/24")
			if err := client.Host.Connect(ctx, peer.AddrInfo{ID: gateway.Host.ID(), Addrs: gateway.Host.Addrs()}); err != nil {
				t.Fatal(err)
			}
			for !client.RoutingTable.HasPeer(gateway.Host.ID()) || !gateway.RoutingTable.HasPeer(client.Host.ID()) {
				select {
				case <-ctx.Done():
					t.Fatal("handshake timed out")
				case <-time.After(10 * time.Millisecond):
				}
			}
			if _, ok := client.RoutingTable.LookupPeer(net.ParseIP("172.24.1.100")); ok {
				t.Fatal("unadvertised destination unexpectedly routable by normal sender")
			}
			readPacket := func(tun *ChannelTun, want []byte) {
				t.Helper()
				result := make(chan []byte, 1)
				go func() { packet, _ := tun.ReadPacket(); result <- packet }()
				select {
				case got := <-result:
					if !bytes.Equal(got, want) {
						t.Fatalf("unexpected packet reached TUN: got %x, want %x", got, want)
					}
				case <-ctx.Done():
					t.Fatal("packet delivery timed out")
				}
			}
			var stream network.Stream
			if direction == "incoming_stream" {
				var err error
				stream, err = client.Host.NewStream(ctx, gateway.Host.ID(), TunnelProtocol)
				if err != nil {
					t.Fatal(err)
				}
				defer stream.Close()
			} else {
				seed := MakeMockUDPPacket(net.ParseIP("10.200.0.1"), net.ParseIP("10.200.0.2"), []byte("open-outgoing-stream"))
				if err := gatewayTun.WritePacket(seed); err != nil {
					t.Fatal(err)
				}
				readPacket(clientTun, seed)
				var ok bool
				stream, ok = client.RoutingTable.GetStream(gateway.Host.ID())
				if !ok {
					t.Fatal("peer has no incoming stream to reply on")
				}
			}
			// Emulate a modified mesh member sending beyond the receiver's range.
			// An allowed packet after each rejected packet is an ordered sentinel:
			// a missing receive-side check fails immediately, without a timeout.
			for _, destination := range []string{"172.24.1.79", "172.24.1.96", "172.24.1.100", "10.200.0.99"} {
				blocked := inboundTestPacket(destination)
				allowed := inboundTestPacket("172.24.1.81")
				for _, packet := range [][]byte{blocked, allowed} {
					if err := writeFrame(stream, packet, nil, nil); err != nil {
						t.Fatal(err)
					}
				}
				readPacket(gatewayTun, allowed)
			}
			meshPacket := inboundTestPacket("10.200.0.1")
			if err := writeFrame(stream, meshPacket, nil, nil); err != nil {
				t.Fatal(err)
			}
			readPacket(gatewayTun, meshPacket)
		})
	}
}
