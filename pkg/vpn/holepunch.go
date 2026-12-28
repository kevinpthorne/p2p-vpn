package vpn

import (
	"log"
	"sync"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/p2p/protocol/holepunch"
	"github.com/multiformats/go-multiaddr"
)

// HolePunchStatus describes observed DCUtR activity, not preliminary direct dials.
type HolePunchStatus struct {
	State string `json:"state"`
	Error string `json:"error,omitempty"`
}

// PeerConnectivity separates the current transport from the last DCUtR result.
// A failed hole punch does not disconnect an existing relay connection.
type PeerConnectivity struct {
	ConnectionType string          `json:"connection_type"`
	HolePunch      HolePunchStatus `json:"hole_punch"`
}

// PeerConnectivity returns a snapshot of live connections and observed hole-punch
// activity. A direct connection takes precedence when both transports are live.
func (d *Node) PeerConnectivity(pid peer.ID) PeerConnectivity {
	return d.holePunch.snapshot(pid)
}

type holePunchTracker struct {
	network.NoopNotifiee
	mu      sync.Mutex
	network network.Network
	peers   map[peer.ID]HolePunchStatus
	stopped bool
}

var _ holepunch.EventTracer = (*holePunchTracker)(nil)

func (t *holePunchTracker) attachNetwork(n network.Network) {
	t.mu.Lock()
	if t.stopped {
		t.mu.Unlock()
		return
	}
	t.network = n
	t.mu.Unlock()
	n.Notify(t)

	// Stop can race with registration; never leave a stopped tracker registered.
	t.mu.Lock()
	stopped := t.stopped
	t.mu.Unlock()
	if stopped {
		n.StopNotify(t)
	}
}

func (t *holePunchTracker) stop() {
	t.mu.Lock()
	t.stopped = true
	clear(t.peers)
	n := t.network
	t.network = nil
	t.mu.Unlock()
	if n != nil {
		n.StopNotify(t)
	}
}

func (t *holePunchTracker) Disconnected(n network.Network, conn network.Conn) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.stopped && n == t.network && peerConnectionType(n, conn.RemotePeer()) == "disconnected" {
		delete(t.peers, conn.RemotePeer())
	}
}

func (t *holePunchTracker) snapshot(pid peer.ID) PeerConnectivity {
	t.mu.Lock()
	defer t.mu.Unlock()
	result := PeerConnectivity{
		ConnectionType: "disconnected",
		HolePunch:      HolePunchStatus{State: "not_attempted"},
	}
	if t.stopped || t.network == nil {
		return result
	}
	result.ConnectionType = peerConnectionType(t.network, pid)
	if result.ConnectionType == "disconnected" {
		// Notifications may arrive after a status request or a tracer callback.
		delete(t.peers, pid)
	} else if status, ok := t.peers[pid]; ok {
		result.HolePunch = status
	}
	return result
}

func peerConnectionType(n network.Network, pid peer.ID) string {
	connectionType := "disconnected"
	for _, conn := range n.ConnsToPeer(pid) {
		if conn.IsClosed() {
			continue
		}
		if _, err := conn.RemoteMultiaddr().ValueForProtocol(multiaddr.P_CIRCUIT); err != nil {
			return "direct"
		}
		connectionType = "relayed"
	}
	return connectionType
}

func (t *holePunchTracker) Trace(event *holepunch.Event) {
	if event == nil || event.Remote == "" || event.Type == holepunch.DirectDialEvtT {
		// The service tries an ordinary direct dial before starting DCUtR. Its
		// failure is not a hole-punch failure, and its success is not DCUtR success.
		return
	}
	t.mu.Lock()
	if t.stopped {
		t.mu.Unlock()
		return
	}
	connectionType := "disconnected"
	if t.network != nil {
		connectionType = peerConnectionType(t.network, event.Remote)
		if connectionType == "disconnected" {
			delete(t.peers, event.Remote)
			t.mu.Unlock()
			return
		}
	}

	status := t.peers[event.Remote]
	switch event.Type {
	case holepunch.StartHolePunchEvtT:
		if value, ok := event.Evt.(*holepunch.StartHolePunchEvt); !ok || value == nil {
			t.mu.Unlock()
			return
		}
		status = HolePunchStatus{State: "attempting"}
	case holepunch.HolePunchAttemptEvtT:
		if value, ok := event.Evt.(*holepunch.HolePunchAttemptEvt); !ok || value == nil {
			t.mu.Unlock()
			return
		}
		// Each real retry emits Start first. A delayed Attempt must not erase a
		// terminal result already observed for that attempt.
		if status.State == "failed" || status.State == "succeeded" {
			t.mu.Unlock()
			return
		}
		status = HolePunchStatus{State: "attempting"}
	case holepunch.EndHolePunchEvtT:
		value, ok := event.Evt.(*holepunch.EndHolePunchEvt)
		if !ok || value == nil || status.State != "attempting" {
			// In particular, an old End arriving after final disconnect/reconnect
			// cannot resurrect the previous connection's failure.
			t.mu.Unlock()
			return
		}
		status = HolePunchStatus{State: "succeeded"}
		if !value.Success {
			status = HolePunchStatus{State: "failed", Error: value.Error}
		}
	case holepunch.ProtocolErrorEvtT:
		value, ok := event.Evt.(*holepunch.ProtocolErrorEvt)
		if !ok || value == nil {
			t.mu.Unlock()
			return
		}
		// Both service roles can fail DCUtR negotiation before emitting Start.
		status = HolePunchStatus{State: "failed", Error: value.Error}
	default:
		t.mu.Unlock()
		return
	}
	if t.peers == nil {
		t.peers = make(map[peer.ID]HolePunchStatus)
	}
	t.peers[event.Remote] = status
	t.mu.Unlock()

	if status.State == "failed" {
		if connectionType == "relayed" {
			log.Printf("WARNING: Hole punch failed with peer %s: %s; VPN transport continues over relay", event.Remote, status.Error)
		} else {
			log.Printf("WARNING: Hole punch failed with peer %s: %s", event.Remote, status.Error)
		}
	}
}
