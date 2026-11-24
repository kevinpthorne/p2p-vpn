package vpn

import (
	"bytes"
	"errors"
	"io"
	"sync"
	"testing"
	"time"
)

type tunIOResult struct {
	packet []byte
	n      int
	err    error
}

func awaitTunResult(t *testing.T, results <-chan tunIOResult) tunIOResult {
	t.Helper()
	select {
	case result := <-results:
		return result
	case <-time.After(2 * time.Second):
		t.Fatal("TUN operation did not unblock")
		return tunIOResult{}
	}
}

type adapterRouteHandler struct {
	configure func(string) error
	add       func(string) error
	delete    func(string) error
}

func (h adapterRouteHandler) OnConfigure(cidr string) error {
	return h.configure(cidr)
}

func (h adapterRouteHandler) OnAddRoute(cidr string) error {
	return h.add(cidr)
}

func (h adapterRouteHandler) OnDeleteRoute(cidr string) error {
	return h.delete(cidr)
}

func TestChannelTunAndFdTun(t *testing.T) {
	t.Run("channel ownership and packet boundaries", func(t *testing.T) {
		tun := NewChannelTun("packet-flow", nil)
		t.Cleanup(func() { _ = tun.Close() })
		if tun.Name() != "packet-flow" {
			t.Fatalf("unexpected name %q", tun.Name())
		}
		packet := []byte{0x45, 1, 2, 3}
		want := append([]byte(nil), packet...)
		if err := tun.WritePacket(packet); err != nil {
			t.Fatal(err)
		}
		packet[1] = 99
		buffer := make([]byte, 32)
		n, err := tun.Read(buffer)
		if err != nil || !bytes.Equal(buffer[:n], want) {
			t.Fatalf("inbound ownership: packet=%v error=%v", buffer[:n], err)
		}
		if n, err := tun.Write(want); err != nil || n != len(want) {
			t.Fatalf("outbound write: n=%d error=%v", n, err)
		}
		want[1] = 77
		outbound, err := tun.ReadPacket()
		if err != nil || !bytes.Equal(outbound, []byte{0x45, 1, 2, 3}) {
			t.Fatalf("outbound ownership: packet=%v error=%v", outbound, err)
		}
		if err := tun.WritePacket([]byte{1, 2, 3}); err != nil {
			t.Fatal(err)
		}
		if err := tun.WritePacket([]byte{4}); err != nil {
			t.Fatal(err)
		}
		if n, err := tun.Read(make([]byte, 2)); n != 0 || !errors.Is(err, io.ErrShortBuffer) {
			t.Fatalf("short read: n=%d error=%v", n, err)
		}
		if n, err := tun.Read(buffer); err != nil || n != 1 || buffer[0] != 4 {
			t.Fatalf("short packet was not discarded: n=%d packet=%v error=%v", n, buffer[:n], err)
		}
	})

	t.Run("channel close overrides queued packets", func(t *testing.T) {
		tun := NewChannelTun("queued", nil)
		if err := tun.WritePacket([]byte{1}); err != nil {
			t.Fatal(err)
		}
		if _, err := tun.Write([]byte{2}); err != nil {
			t.Fatal(err)
		}
		for range 2 {
			if err := tun.Close(); err != nil {
				t.Fatal(err)
			}
		}
		for range 20 {
			if n, err := tun.Read(make([]byte, 8)); n != 0 || !errors.Is(err, io.EOF) {
				t.Fatalf("closed read: n=%d error=%v", n, err)
			}
			if packet, err := tun.ReadPacket(); packet != nil || !errors.Is(err, io.EOF) {
				t.Fatalf("closed packet read: packet=%v error=%v", packet, err)
			}
			if err := tun.WritePacket([]byte{3}); !errors.Is(err, io.ErrClosedPipe) {
				t.Fatalf("closed packet write: %v", err)
			}
			if n, err := tun.Write([]byte{4}); n != 0 || !errors.Is(err, io.ErrClosedPipe) {
				t.Fatalf("closed write: n=%d error=%v", n, err)
			}
		}
	})

	t.Run("channel close unblocks producers", func(t *testing.T) {
		tun := NewChannelTun("full", nil)
		t.Cleanup(func() { _ = tun.Close() })
		for range 1024 {
			if err := tun.WritePacket([]byte{1}); err != nil {
				t.Fatal(err)
			}
			if _, err := tun.Write([]byte{2}); err != nil {
				t.Fatal(err)
			}
		}
		results := make(chan tunIOResult, 2)
		go func() { results <- tunIOResult{err: tun.WritePacket([]byte{3})} }()
		go func() {
			n, err := tun.Write([]byte{4})
			results <- tunIOResult{n: n, err: err}
		}()
		select {
		case result := <-results:
			t.Fatalf("full queue did not block: %+v", result)
		default:
		}
		_ = tun.Close()
		for range 2 {
			if result := awaitTunResult(t, results); result.n != 0 || !errors.Is(result.err, io.ErrClosedPipe) {
				t.Fatalf("blocked write: %+v", result)
			}
		}
	})

	t.Run("channel close unblocks consumers", func(t *testing.T) {
		tun := NewChannelTun("empty", nil)
		t.Cleanup(func() { _ = tun.Close() })
		results := make(chan tunIOResult, 2)
		go func() {
			n, err := tun.Read(make([]byte, 32))
			results <- tunIOResult{n: n, err: err}
		}()
		go func() {
			packet, err := tun.ReadPacket()
			results <- tunIOResult{packet: packet, err: err}
		}()
		_ = tun.Close()
		for range 2 {
			if result := awaitTunResult(t, results); result.n != 0 || !errors.Is(result.err, io.EOF) {
				t.Fatalf("blocked read: %+v", result)
			}
		}
	})

	t.Run("route callbacks and nil handler", func(t *testing.T) {
		failure := errors.New("native route failure")
		var calls []string
		handler := adapterRouteHandler{
			configure: func(cidr string) error { calls = append(calls, "configure:"+cidr); return failure },
			add:       func(cidr string) error { calls = append(calls, "add:"+cidr); return failure },
			delete:    func(cidr string) error { calls = append(calls, "delete:"+cidr); return failure },
		}
		for _, native := range []RouteHandler{nil, handler} {
			tun := NewChannelTun("routes", native)
			for _, call := range []func(string) error{tun.Configure, tun.AddRoute, tun.DeleteRoute} {
				err := call("10.200.0.1/24")
				if native == nil && err != nil || native != nil && !errors.Is(err, failure) {
					t.Fatalf("callback error: %v", err)
				}
			}
			_ = tun.Close()
		}
		if len(calls) != 3 || calls[0] != "configure:10.200.0.1/24" || calls[1] != "add:10.200.0.1/24" || calls[2] != "delete:10.200.0.1/24" {
			t.Fatalf("route calls: %v", calls)
		}
	})
}

func TestMockTunPacketOwnershipAndClose(t *testing.T) {
	tun := NewMockTun("fixture").(*MockTun)
	packet := []byte{1, 2, 3}
	tun.InjectPacket(packet)
	packet[0] = 99
	buffer := make([]byte, 3)
	if n, err := tun.Read(buffer); n != 3 || err != nil || buffer[0] != 1 {
		t.Fatalf("injection ownership: n=%d packet=%v error=%v", n, buffer, err)
	}
	var observed []byte
	tun.OnWrite = func(packet []byte) { observed = packet }
	if _, err := tun.Write(packet); err != nil {
		t.Fatal(err)
	}
	packet[0] = 88
	if observed[0] != 99 {
		t.Fatalf("write callback did not own packet: %v", observed)
	}
	tun.InjectPacket([]byte{1, 2, 3})
	if n, err := tun.Read(make([]byte, 1)); n != 0 || !errors.Is(err, io.ErrShortBuffer) {
		t.Fatalf("short mock read: n=%d error=%v", n, err)
	}
	var workers sync.WaitGroup
	for range 4 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for range 1000 {
				tun.InjectPacket([]byte{1})
			}
		}()
	}
	_ = tun.Close()
	_ = tun.Close()
	workers.Wait()
	if n, err := tun.Read(buffer); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("closed mock read: n=%d error=%v", n, err)
	}
	if n, err := tun.Write(buffer); n != 0 || !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("closed mock write: n=%d error=%v", n, err)
	}
}
