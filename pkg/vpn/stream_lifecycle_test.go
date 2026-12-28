package vpn

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
)

// A live transport whose peer stops processing stream bytes, as can happen
// across suspend. net.Pipe gives real blocking I/O and deadline semantics.
type stalledStream struct {
	network.Stream
	pipe net.Conn
}

func (s *stalledStream) Read(p []byte) (int, error)         { return s.pipe.Read(p) }
func (s *stalledStream) Write(p []byte) (int, error)        { return s.pipe.Write(p) }
func (s *stalledStream) Close() error                       { return s.pipe.Close() }
func (s *stalledStream) Reset() error                       { return s.pipe.Close() }
func (s *stalledStream) SetDeadline(t time.Time) error      { return s.pipe.SetDeadline(t) }
func (s *stalledStream) SetWriteDeadline(t time.Time) error { return s.pipe.SetWriteDeadline(t) }
func (s *stalledStream) Conn() network.Conn                 { return stalledConn{} }

type stalledConn struct{ network.Conn }

func (stalledConn) RemotePeer() peer.ID { return peer.ID("stalled-peer") }

type stalledHost struct {
	host.Host
	stream network.Stream
}

func (h stalledHost) NewStream(context.Context, peer.ID, ...protocol.ID) (network.Stream, error) {
	return h.stream, nil
}

func newStalledStream(t *testing.T) *stalledStream {
	t.Helper()
	local, remote := net.Pipe()
	t.Cleanup(func() { _ = local.Close(); _ = remote.Close() })
	return &stalledStream{pipe: local}
}

func TestHandshakeCancellationInterruptsEstablishedIO(t *testing.T) {
	for _, direction := range []string{"incoming_read", "outgoing_write"} {
		t.Run(direction, func(t *testing.T) {
			stream := newStalledStream(t)
			ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
			defer cancel()
			done := make(chan struct{})
			go func() {
				defer close(done)
				if direction == "incoming_read" {
					HandleIncomingHandshake(ctx, nil, stream, "endpoint", "10.200.0.1/24", nil, NewRoutingTable(), nil, nil, nil, false)
				} else {
					PushHandshake(ctx, stalledHost{stream: stream}, peer.ID("stalled-peer"), "endpoint", "10.200.0.1/24", nil, NewRoutingTable(), nil, nil, nil, false)
				}
			}()
			t.Cleanup(func() { _ = stream.Reset(); <-done })
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("handshake ignored cancellation after stream creation")
			}
		})
	}
}

type shortDeadlineStream struct {
	*stalledStream
	deadline time.Time
}

func (s *shortDeadlineStream) SetWriteDeadline(deadline time.Time) error {
	s.deadline = deadline
	// Keep the test fast while exercising a real blocked write, rather than
	// sleeping for the production ten-second bound.
	return s.pipe.SetWriteDeadline(time.Now().Add(30 * time.Millisecond))
}

func TestTunnelWriteHasFrameDeadline(t *testing.T) {
	stream := &shortDeadlineStream{stalledStream: newStalledStream(t)}
	started := time.Now()
	err := writeTunnelFrame(stream, []byte{0x45, 0, 0, 20}, nil, nil)
	var timeout net.Error
	if !errors.As(err, &timeout) || !timeout.Timeout() {
		t.Fatalf("stalled write did not time out: %v", err)
	}
	if delta := stream.deadline.Sub(started); delta < tunnelWriteTimeout || delta > tunnelWriteTimeout+time.Second {
		t.Fatalf("unexpected frame deadline %s", delta)
	}
}

func TestNodeStopCancelsUncachedStream(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	node := &Node{ctx: ctx, cancel: cancel, RoutingTable: NewRoutingTable(), Tun: NewMockTun("shutdown")}
	stream := newStalledStream(t)
	ready := make(chan struct{})
	node.run(func() {
		release := cancelStreamOnDone(ctx, stream)
		defer release()
		close(ready)
		_, _ = stream.Read(make([]byte, 1))
	})
	<-ready
	done := make(chan error, 1)
	go func() { done <- node.Stop() }()
	t.Cleanup(func() { _ = stream.Reset() })
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("shutdown left an uncached stream reader blocked")
	}
}

func TestRoutingCloseRejectsLateStream(t *testing.T) {
	rt := NewRoutingTable()
	if err := rt.Close(); err != nil {
		t.Fatal(err)
	}
	stream := newStalledStream(t)
	if rt.SetStream(peer.ID("late-peer"), stream) {
		t.Fatal("stream registered after routing shutdown")
	}
	if _, err := stream.Read(make([]byte, 1)); err == nil {
		t.Fatal("late stream was not reset")
	}
}
