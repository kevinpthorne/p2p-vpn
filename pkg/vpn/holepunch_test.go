package vpn

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	mocknet "github.com/libp2p/go-libp2p/p2p/net/mock"
	"github.com/libp2p/go-libp2p/p2p/protocol/holepunch"
	"github.com/multiformats/go-multiaddr"
)

// Only the network/connection observations consumed by diagnostics are replaced.
// Real mocknet lifecycle notifications are exercised separately below.
type holePunchTestNetwork struct {
	network.Network
	mu        sync.Mutex
	conns     []*holePunchTestConn
	notifiers map[network.Notifiee]struct{}
}

type holePunchTestConn struct {
	network.Conn
	remote peer.ID
	addr   multiaddr.Multiaddr
	closed atomic.Bool
}

func (c *holePunchTestConn) RemotePeer() peer.ID                  { return c.remote }
func (c *holePunchTestConn) RemoteMultiaddr() multiaddr.Multiaddr { return c.addr }
func (c *holePunchTestConn) IsClosed() bool                       { return c.closed.Load() }

func (n *holePunchTestNetwork) ConnsToPeer(pid peer.ID) []network.Conn {
	n.mu.Lock()
	defer n.mu.Unlock()
	var conns []network.Conn
	for _, conn := range n.conns {
		if conn.remote == pid {
			conns = append(conns, conn)
		}
	}
	return conns
}

func (n *holePunchTestNetwork) Notify(notifier network.Notifiee) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.notifiers == nil {
		n.notifiers = make(map[network.Notifiee]struct{})
	}
	n.notifiers[notifier] = struct{}{}
}

func (n *holePunchTestNetwork) StopNotify(notifier network.Notifiee) {
	n.mu.Lock()
	defer n.mu.Unlock()
	delete(n.notifiers, notifier)
}

func (n *holePunchTestNetwork) connect(t *testing.T, pid peer.ID, address string) *holePunchTestConn {
	t.Helper()
	addr, err := multiaddr.NewMultiaddr(address)
	if err != nil {
		t.Fatal(err)
	}
	conn := &holePunchTestConn{remote: pid, addr: addr}
	n.mu.Lock()
	n.conns = append(n.conns, conn)
	n.mu.Unlock()
	return conn
}

func (n *holePunchTestNetwork) disconnect(conn *holePunchTestConn) {
	n.mu.Lock()
	conn.closed.Store(true)
	for i, current := range n.conns {
		if current == conn {
			n.conns = append(n.conns[:i], n.conns[i+1:]...)
			break
		}
	}
	notifiers := make([]network.Notifiee, 0, len(n.notifiers))
	for notifier := range n.notifiers {
		notifiers = append(notifiers, notifier)
	}
	n.mu.Unlock()
	for _, notifier := range notifiers {
		notifier.Disconnected(n, conn)
	}
}

func newHolePunchTestNode(t *testing.T) (*Node, *holePunchTestNetwork, peer.ID) {
	t.Helper()
	n := &holePunchTestNetwork{}
	pid := peer.ID("hole-punch-peer")
	n.connect(t, pid, "/ip4/192.0.2.1/tcp/4001/p2p-circuit")
	node := NewNode(NodeConfig{})
	node.holePunch.attachNetwork(n)
	t.Cleanup(func() { _ = node.Stop() })
	return node, n, pid
}

func traceHolePunchTestEvent(node *Node, pid peer.ID, eventType string, value any) {
	node.holePunch.Trace(&holepunch.Event{Remote: pid, Type: eventType, Evt: value})
}

func assertPeerConnectivity(t *testing.T, node *Node, pid peer.ID, connectionType, state, failure string) {
	t.Helper()
	want := PeerConnectivity{
		ConnectionType: connectionType,
		HolePunch:      HolePunchStatus{State: state, Error: failure},
	}
	if got := node.PeerConnectivity(pid); got != want {
		t.Fatalf("connectivity = %+v; want %+v", got, want)
	}
}

func TestPeerConnectivityHolePunchTransitions(t *testing.T) {
	node, _, pid := newHolePunchTestNode(t)
	assertPeerConnectivity(t, node, pid, "relayed", "not_attempted", "")

	traceHolePunchTestEvent(node, pid, holepunch.StartHolePunchEvtT, &holepunch.StartHolePunchEvt{})
	assertPeerConnectivity(t, node, pid, "relayed", "attempting", "")
	traceHolePunchTestEvent(node, pid, holepunch.HolePunchAttemptEvtT, &holepunch.HolePunchAttemptEvt{Attempt: 1})
	assertPeerConnectivity(t, node, pid, "relayed", "attempting", "")
	traceHolePunchTestEvent(node, pid, holepunch.EndHolePunchEvtT, &holepunch.EndHolePunchEvt{Error: "simultaneous dial timed out"})
	assertPeerConnectivity(t, node, pid, "relayed", "failed", "simultaneous dial timed out")

	// A delayed duplicate Attempt cannot turn the completed failure back into
	// "attempting". The service emits a new Start for every actual retry.
	traceHolePunchTestEvent(node, pid, holepunch.HolePunchAttemptEvtT, &holepunch.HolePunchAttemptEvt{Attempt: 1})
	assertPeerConnectivity(t, node, pid, "relayed", "failed", "simultaneous dial timed out")
	traceHolePunchTestEvent(node, pid, holepunch.StartHolePunchEvtT, &holepunch.StartHolePunchEvt{})
	assertPeerConnectivity(t, node, pid, "relayed", "attempting", "")
	traceHolePunchTestEvent(node, pid, holepunch.EndHolePunchEvtT, &holepunch.EndHolePunchEvt{Success: true})
	assertPeerConnectivity(t, node, pid, "relayed", "succeeded", "")

	// Terminal duplicates cannot demote a completed success.
	traceHolePunchTestEvent(node, pid, holepunch.EndHolePunchEvtT, &holepunch.EndHolePunchEvt{Error: "old failure"})
	assertPeerConnectivity(t, node, pid, "relayed", "succeeded", "")
}

func TestPeerConnectivityProtocolErrorBeforeStart(t *testing.T) {
	node, _, pid := newHolePunchTestNode(t)
	traceHolePunchTestEvent(node, pid, holepunch.ProtocolErrorEvtT, &holepunch.ProtocolErrorEvt{Error: "failed to open hole-punching stream: protocol not supported"})
	assertPeerConnectivity(t, node, pid, "relayed", "failed", "failed to open hole-punching stream: protocol not supported")
	traceHolePunchTestEvent(node, pid, holepunch.StartHolePunchEvtT, &holepunch.StartHolePunchEvt{})
	assertPeerConnectivity(t, node, pid, "relayed", "attempting", "")
}

func TestPeerConnectivityDirectDialIsNotHolePunch(t *testing.T) {
	node, n, pid := newHolePunchTestNode(t)
	traceHolePunchTestEvent(node, pid, holepunch.DirectDialEvtT, &holepunch.DirectDialEvt{Error: "preliminary dial failed"})
	assertPeerConnectivity(t, node, pid, "relayed", "not_attempted", "")
	n.connect(t, pid, "/ip4/198.51.100.2/tcp/4001")
	traceHolePunchTestEvent(node, pid, holepunch.DirectDialEvtT, &holepunch.DirectDialEvt{Success: true})
	assertPeerConnectivity(t, node, pid, "direct", "not_attempted", "")
	assertPeerConnectivity(t, node, peer.ID("unknown-peer"), "disconnected", "not_attempted", "")
}

func TestPeerConnectivityMixedConnections(t *testing.T) {
	for _, relayFirst := range []bool{true, false} {
		name := "direct-first"
		if relayFirst {
			name = "relay-first"
		}
		t.Run(name, func(t *testing.T) {
			node := NewNode(NodeConfig{})
			n := &holePunchTestNetwork{}
			pid := peer.ID("mixed-peer")
			node.holePunch.attachNetwork(n)
			t.Cleanup(func() { _ = node.Stop() })
			var relay, direct *holePunchTestConn
			addRelay := func() { relay = n.connect(t, pid, "/ip4/192.0.2.1/tcp/4001/p2p-circuit") }
			// A hostname containing the protocol's spelling is still direct.
			addDirect := func() { direct = n.connect(t, pid, "/dns4/p2p-circuit.example/tcp/4001") }
			if relayFirst {
				addRelay()
				addDirect()
			} else {
				addDirect()
				addRelay()
			}
			traceHolePunchTestEvent(node, pid, holepunch.ProtocolErrorEvtT, &holepunch.ProtocolErrorEvt{Error: "coordination failed"})
			assertPeerConnectivity(t, node, pid, "direct", "failed", "coordination failed")
			n.disconnect(direct)
			assertPeerConnectivity(t, node, pid, "relayed", "failed", "coordination failed")
			n.disconnect(relay)
			assertPeerConnectivity(t, node, pid, "disconnected", "not_attempted", "")
			n.connect(t, pid, "/ip4/192.0.2.1/tcp/4001/p2p-circuit")
			assertPeerConnectivity(t, node, pid, "relayed", "not_attempted", "")
		})
	}
}

func TestPeerConnectivityFinalDisconnectAndLateEvents(t *testing.T) {
	mn := mocknet.New()
	t.Cleanup(func() { _ = mn.Close() })
	local, err := mn.GenPeer()
	if err != nil {
		t.Fatal(err)
	}
	remote, err := mn.GenPeer()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mn.LinkPeers(local.ID(), remote.ID()); err != nil {
		t.Fatal(err)
	}
	node := NewNode(NodeConfig{})
	node.holePunch.attachNetwork(local.Network())
	t.Cleanup(func() { _ = node.Stop() })
	pid := remote.ID()
	conn, err := mn.ConnectPeers(local.ID(), pid)
	if err != nil {
		t.Fatal(err)
	}
	traceHolePunchTestEvent(node, pid, holepunch.StartHolePunchEvtT, &holepunch.StartHolePunchEvt{})
	traceHolePunchTestEvent(node, pid, holepunch.EndHolePunchEvtT, &holepunch.EndHolePunchEvt{Error: "previous session failed"})
	assertPeerConnectivity(t, node, pid, "direct", "failed", "previous session failed")

	closeAndWait := func(conn network.Conn) {
		t.Helper()
		disconnected := make(chan struct{}, 1)
		observer := &network.NotifyBundle{DisconnectedF: func(_ network.Network, closed network.Conn) {
			if closed == conn {
				disconnected <- struct{}{}
			}
		}}
		local.Network().Notify(observer)
		if err := conn.Close(); err != nil {
			t.Fatal(err)
		}
		select {
		case <-disconnected:
		case <-time.After(3 * time.Second):
			t.Fatal("mocknet did not deliver final disconnect")
		}
		// mocknet serializes notifications with StopNotify. This is a barrier
		// for the tracker's callback without reading status and clearing it there.
		local.Network().StopNotify(observer)
	}

	closeAndWait(conn)
	conn, err = mn.ConnectPeers(local.ID(), pid)
	if err != nil {
		t.Fatal(err)
	}
	assertPeerConnectivity(t, node, pid, "direct", "not_attempted", "")
	traceHolePunchTestEvent(node, pid, holepunch.EndHolePunchEvtT, &holepunch.EndHolePunchEvt{Error: "late old End"})
	assertPeerConnectivity(t, node, pid, "direct", "not_attempted", "")

	closeAndWait(conn)
	traceHolePunchTestEvent(node, pid, holepunch.StartHolePunchEvtT, &holepunch.StartHolePunchEvt{})
	traceHolePunchTestEvent(node, pid, holepunch.HolePunchAttemptEvtT, &holepunch.HolePunchAttemptEvt{Attempt: 2})
	traceHolePunchTestEvent(node, pid, holepunch.EndHolePunchEvtT, &holepunch.EndHolePunchEvt{Error: "late disconnected End"})
	traceHolePunchTestEvent(node, pid, holepunch.ProtocolErrorEvtT, &holepunch.ProtocolErrorEvt{Error: "late disconnected negotiation"})
	if _, err := mn.ConnectPeers(local.ID(), pid); err != nil {
		t.Fatal(err)
	}
	assertPeerConnectivity(t, node, pid, "direct", "not_attempted", "")
}

func TestPeerConnectivityStopAndNewNode(t *testing.T) {
	node, n, pid := newHolePunchTestNode(t)
	traceHolePunchTestEvent(node, pid, holepunch.ProtocolErrorEvtT, &holepunch.ProtocolErrorEvt{Error: "old node failure"})
	assertPeerConnectivity(t, node, pid, "relayed", "failed", "old node failure")

	next := NewNode(NodeConfig{})
	next.holePunch.attachNetwork(n)
	t.Cleanup(func() { _ = next.Stop() })
	assertPeerConnectivity(t, next, pid, "relayed", "not_attempted", "")
	if err := node.Stop(); err != nil {
		t.Fatal(err)
	}
	traceHolePunchTestEvent(node, pid, holepunch.ProtocolErrorEvtT, &holepunch.ProtocolErrorEvt{Error: "late stopped event"})
	assertPeerConnectivity(t, node, pid, "disconnected", "not_attempted", "")
	assertPeerConnectivity(t, next, pid, "relayed", "not_attempted", "")
}
