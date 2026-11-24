package vpn

import (
	"io"
	"sync"
)

// ChannelTun exchanges whole IPv4 packets with a native packet-flow owner.
// WritePacket feeds OS packets to Go; ReadPacket takes Go packets to the OS.
// Closing the adapter discards pending packets and wakes all blocked callers.
type ChannelTun struct {
	tunRoutes
	name      string
	inbound   chan []byte
	outbound  chan []byte
	done      chan struct{}
	closeOnce sync.Once
}

func NewChannelTun(name string, handler RouteHandler) *ChannelTun {
	return &ChannelTun{
		tunRoutes: tunRoutes{handler: handler},
		name:      name,
		inbound:   make(chan []byte, 1024),
		outbound:  make(chan []byte, 1024),
		done:      make(chan struct{}),
	}
}

func (t *ChannelTun) Name() string {
	return t.name
}

func (t *ChannelTun) Read(p []byte) (int, error) {
	packet, err := dequeuePacket(t.inbound, t.done)
	if err != nil {
		return 0, err
	}
	return copyPacket(p, packet)
}

func (t *ChannelTun) Write(p []byte) (int, error) {
	if err := enqueuePacket(t.outbound, t.done, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (t *ChannelTun) WritePacket(packet []byte) error {
	return enqueuePacket(t.inbound, t.done, packet)
}

func (t *ChannelTun) ReadPacket() ([]byte, error) {
	return dequeuePacket(t.outbound, t.done)
}

func (t *ChannelTun) Close() error {
	t.closeOnce.Do(func() { close(t.done) })
	return nil
}

func isTunClosed(done <-chan struct{}) bool {
	select {
	case <-done:
		return true
	default:
		return false
	}
}

func enqueuePacket(queue chan<- []byte, done <-chan struct{}, packet []byte) error {
	if isTunClosed(done) {
		return io.ErrClosedPipe
	}
	owned := append([]byte(nil), packet...)
	select {
	case <-done:
		return io.ErrClosedPipe
	case queue <- owned:
		// A ready queue must not hide a simultaneous close.
		if isTunClosed(done) {
			return io.ErrClosedPipe
		}
		return nil
	}
}

func dequeuePacket(queue <-chan []byte, done <-chan struct{}) ([]byte, error) {
	if isTunClosed(done) {
		return nil, io.EOF
	}
	select {
	case <-done:
		return nil, io.EOF
	case packet := <-queue:
		if isTunClosed(done) {
			return nil, io.EOF
		}
		return packet, nil
	}
}

func copyPacket(dst, packet []byte) (int, error) {
	if len(dst) < len(packet) {
		return 0, io.ErrShortBuffer
	}
	return copy(dst, packet), nil
}
