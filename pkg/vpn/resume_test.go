package vpn

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kevinpthorne/p2p-vpn/pkg/pki"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
)

func TestWatchClockGaps(t *testing.T) {
	for _, tc := range []struct {
		name string
		gap  time.Duration
		want int32
	}{
		{"ordinary tick", resumeCheckInterval, 0},
		{"host sleep or paused VM", 2 * time.Minute, 1},
		{"backward clock adjustment", -2 * time.Minute, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var reads, recoveries atomic.Int32
			base := time.Now()
			ticks := make(chan time.Time, 1)
			// The ticker's buffered timestamp may predate resume. The monitor
			// must sample the clock instead of inspecting this timestamp.
			ticks <- base
			now := func() time.Time {
				if reads.Add(1) == 1 {
					return base
				}
				cancel()
				return base.Add(tc.gap)
			}
			watchClockGaps(ctx, ticks, now, func() { recoveries.Add(1) })
			if got := recoveries.Load(); got != tc.want {
				t.Fatalf("recoveries = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestResumeRebuildsTunnelsAndRoutes(t *testing.T) {
	oldCipher, oldSalt, oldSeq := dataAEAD, nonceSalt, nonceSeq
	oldCA, oldSignature := pki.CAPubKey, pki.NodeSignature
	t.Cleanup(func() {
		dataAEAD, nonceSalt, nonceSeq = oldCipher, oldSalt, oldSeq
		pki.CAPubKey, pki.NodeSignature = oldCA, oldSignature
	})
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	start := func(name, ip, subnet string) (*Node, *ChannelTun, *observedRoutes) {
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
		n := NewNode(NodeConfig{
			Mode: "endpoint", ClusterID: "resume-regression", TunIP: ip, Advertise: subnet,
			CustomTun: tun, DataDir: t.TempDir(), IdentityKeyContent: base64.StdEncoding.EncodeToString(raw),
			DataKeyContent: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
		})
		if err := n.Start(ctx); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := n.Stop(); err != nil {
				t.Error(err)
			}
		})
		return n, tun, routes
	}
	a, aTun, routes := start("a", "10.200.0.1/24", "10.100.1.0/24")
	b, bTun, _ := start("b", "10.200.0.2/24", "10.100.2.0/24")
	if err := a.Host.Connect(ctx, peer.AddrInfo{ID: b.Host.ID(), Addrs: b.Host.Addrs()}); err != nil {
		t.Fatal(err)
	}
	waitFor := func(label string, ready func() bool) {
		t.Helper()
		for !ready() {
			select {
			case <-ctx.Done():
				t.Fatal("timeout: " + label)
			case <-time.After(10 * time.Millisecond):
			}
		}
	}
	registered := func() bool { return a.RoutingTable.HasPeer(b.Host.ID()) && b.RoutingTable.HasPeer(a.Host.ID()) }
	waitFor("initial handshake", registered)
	packet := MakeMockUDPPacket(net.ParseIP("10.200.0.1"), net.ParseIP("10.100.2.25"), []byte("resume-packet"))
	deliver := func() {
		t.Helper()
		if err := aTun.WritePacket(packet); err != nil {
			t.Fatal(err)
		}
		result := make(chan []byte, 1)
		go func() { got, _ := bTun.ReadPacket(); result <- got }()
		select {
		case got := <-result:
			if !bytes.Equal(got, packet) {
				t.Fatal("packet changed")
			}
		case <-ctx.Done():
			t.Fatal("packet delivery timeout")
		}
	}
	deliver()
	// A timed-out routing handshake can leave the transport connected. The
	// retry path must recover routes without requiring a transport disconnect.
	connectionID := a.Host.Network().ConnsToPeer(b.Host.ID())[0].ID()
	if err := a.RoutingTable.UnregisterPeer(b.Host.ID(), aTun); err != nil {
		t.Fatal(err)
	}
	a.reconnectPeer(a.Host.Peerstore().PeerInfo(b.Host.ID()))
	waitFor("handshake retry on existing transport", registered)
	if a.Host.Network().ConnsToPeer(b.Host.ID())[0].ID() != connectionID {
		t.Fatal("handshake retry unnecessarily replaced the transport")
	}
	deliver()
	oldStream, ok := a.RoutingTable.GetStream(b.Host.ID())
	if !ok {
		t.Fatal("no initial tunnel")
	}
	// Exercise the actual recovery path selected by the clock-gap monitor.
	a.recoverAfterResume()
	waitFor("resume handshake", registered)
	deliver()
	newStream, ok := a.RoutingTable.GetStream(b.Host.ID())
	if !ok || oldStream == newStream {
		t.Fatal("stale tunnel was reused after resume")
	}
	adds, deletes := routes.count("10.100.2.0/24")
	if adds < 2 || deletes < 1 {
		t.Fatalf("routes were not rebuilt: adds=%d deletes=%d", adds, deletes)
	}
}
