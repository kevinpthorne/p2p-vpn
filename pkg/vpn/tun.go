package vpn

import (
	"fmt"
	"io"
	"sync"
)

// TunInterface defines the interface for our TUN device
type TunInterface interface {
	io.ReadWriteCloser
	Name() string
	Configure(ipCIDR string) error
	AddRoute(subnetCIDR string) error
	DeleteRoute(subnetCIDR string) error
}

// RouteHandler delegates interface settings to the native owner of a TUN.
// Callbacks run without adapter locks and may replace an FdTun descriptor.
type RouteHandler interface {
	OnConfigure(ipCIDR string) error
	OnAddRoute(subnetCIDR string) error
	OnDeleteRoute(subnetCIDR string) error
}

type tunRoutes struct {
	handler RouteHandler
}

func (r tunRoutes) Configure(ipCIDR string) error {
	if r.handler == nil {
		return nil
	}
	return r.handler.OnConfigure(ipCIDR)
}

func (r tunRoutes) AddRoute(subnetCIDR string) error {
	if r.handler == nil {
		return nil
	}
	return r.handler.OnAddRoute(subnetCIDR)
}

func (r tunRoutes) DeleteRoute(subnetCIDR string) error {
	if r.handler == nil {
		return nil
	}
	return r.handler.OnDeleteRoute(subnetCIDR)
}

// MockTun acts as a dry-run mock TUN interface
type MockTun struct {
	name      string
	readCh    chan []byte
	done      chan struct{}
	closeOnce sync.Once
	// Set OnWrite before handing the mock to a running node. The callback owns
	// its packet copy and may retain it after Write returns.
	OnWrite func([]byte)
}

func NewMockTun(name string) TunInterface {
	return &MockTun{
		name:   name,
		readCh: make(chan []byte, 100),
		done:   make(chan struct{}),
	}
}

func (m *MockTun) Read(p []byte) (n int, err error) {
	pkt, err := dequeuePacket(m.readCh, m.done)
	if err != nil {
		return 0, err
	}
	return copyPacket(p, pkt)
}

func (m *MockTun) InjectPacket(pkt []byte) {
	if isTunClosed(m.done) {
		return
	}
	packet := append([]byte(nil), pkt...)
	select {
	case <-m.done:
	case m.readCh <- packet:
	default:
		// Preserve the fixture's nonblocking, drop-on-full injection API.
	}
}

func (m *MockTun) Write(p []byte) (n int, err error) {
	if isTunClosed(m.done) {
		return 0, io.ErrClosedPipe
	}
	// Log packet writes in hex or size
	fmt.Printf("📦 [MockTUN %s] Write: intercepted raw IP packet of size %d bytes\n", m.name, len(p))
	if len(p) > 28 && p[9] == 17 { // IPv4 protocol 17 = UDP
		payload := p[28:]
		fmt.Printf("   💬 UDP Payload (Decrypted): %s\n", string(payload))
	}
	if m.OnWrite != nil {
		m.OnWrite(append([]byte(nil), p...))
	}
	return len(p), nil
}

func (m *MockTun) Close() error {
	m.closeOnce.Do(func() {
		close(m.done)
		fmt.Printf("📦 [MockTUN %s] Close interface\n", m.name)
	})
	return nil
}

func (m *MockTun) Name() string {
	return m.name
}

func (m *MockTun) Configure(ipCIDR string) error {
	fmt.Printf("📦 [MockTUN %s] Configure: setting IP %s\n", m.name, ipCIDR)
	return nil
}

func (m *MockTun) AddRoute(subnetCIDR string) error {
	fmt.Printf("📦 [MockTUN %s] AddRoute: routing subnet %s to interface\n", m.name, subnetCIDR)
	return nil
}

func (m *MockTun) DeleteRoute(subnetCIDR string) error {
	fmt.Printf("📦 [MockTUN %s] DeleteRoute: removing route for subnet %s\n", m.name, subnetCIDR)
	return nil
}
