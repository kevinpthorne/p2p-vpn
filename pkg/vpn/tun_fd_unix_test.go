//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd

package vpn

import (
	"bytes"
	"errors"
	"io"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func tunSocketPair(t *testing.T) (int, int) {
	t.Helper()
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	// The caller transfers the first descriptor to FdTun, which owns its close.
	t.Cleanup(func() { _ = unix.Close(pair[1]) })
	return pair[0], pair[1]
}

func requireTunFDClosed(t *testing.T, fd int) {
	t.Helper()
	if _, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); !errors.Is(err, unix.EBADF) {
		t.Fatalf("descriptor %d not consumed/closed: %v", fd, err)
	}
}

func TestChannelTunAndFdTunDescriptor(t *testing.T) {
	t.Run("blocked read follows replacement generations", func(t *testing.T) {
		fd, remote := tunSocketPair(t)
		tun, err := NewFdTun(fd, "android-tun", nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = tun.Close() })
		if tun.Name() != "android-tun" {
			t.Fatalf("unexpected adapter name %q", tun.Name())
		}
		for generation := range 3 {
			results := make(chan tunIOResult, 1)
			started := make(chan struct{})
			go func() {
				buffer := make([]byte, 64)
				close(started)
				n, err := tun.Read(buffer)
				results <- tunIOResult{packet: buffer[:n], n: n, err: err}
			}()
			<-started
			select {
			case result := <-results:
				t.Fatalf("empty descriptor read did not block: %+v", result)
			case <-time.After(10 * time.Millisecond):
			}
			nextFD, nextRemote := tunSocketPair(t)
			replaced := make(chan tunIOResult, 1)
			go func() { replaced <- tunIOResult{err: tun.ReplaceFD(nextFD)} }()
			if result := awaitTunResult(t, replaced); result.err != nil {
				t.Fatal(result.err)
			}
			requireTunFDClosed(t, fd)
			fd, remote = nextFD, nextRemote
			packet := []byte{0x45, byte(generation), 1, 2, 3}
			if _, err := unix.Write(remote, packet); err != nil {
				t.Fatal(err)
			}
			result := awaitTunResult(t, results)
			if result.err != nil || !bytes.Equal(result.packet, packet) {
				t.Fatalf("generation %d read: %+v", generation, result)
			}
		}
		if err := tun.ReplaceFD(-1); err == nil {
			t.Fatal("invalid replacement succeeded")
		}
		packet := []byte{0x45, 5, 6, 7}
		if n, err := tun.Write(packet); n != len(packet) || err != nil {
			t.Fatalf("write after rejected replacement: n=%d error=%v", n, err)
		}
		if err := unix.SetNonblock(remote, true); err != nil {
			t.Fatal(err)
		}
		buffer := make([]byte, 64)
		n, err := unix.Read(remote, buffer)
		if err != nil || !bytes.Equal(buffer[:n], packet) {
			t.Fatalf("descriptor outbound packet: packet=%v error=%v", buffer[:max(n, 0)], err)
		}
		for _, call := range []func(string) error{tun.Configure, tun.AddRoute, tun.DeleteRoute} {
			if err := call("10.200.0.1/24"); err != nil {
				t.Fatalf("nil route handler: %v", err)
			}
		}
	})

	t.Run("close interrupts a blocked descriptor write", func(t *testing.T) {
		pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = unix.Close(pair[1]) })
		tun, err := NewFdTun(pair[0], "blocked-write", nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = tun.Close() })
		packet := make([]byte, 16*1024)
		full := false
		for range 10000 {
			_, err := unix.Write(pair[0], packet)
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EWOULDBLOCK) {
				full = true
				break
			}
			if err != nil {
				t.Fatal(err)
			}
		}
		if !full {
			t.Fatal("could not fill socket write buffer")
		}
		results := make(chan tunIOResult, 1)
		go func() {
			n, err := tun.Write(packet)
			results <- tunIOResult{n: n, err: err}
		}()
		select {
		case result := <-results:
			t.Fatalf("full descriptor write did not block: %+v", result)
		case <-time.After(10 * time.Millisecond):
		}
		closed := make(chan tunIOResult, 1)
		go func() { closed <- tunIOResult{err: tun.Close()} }()
		if result := awaitTunResult(t, closed); result.err != nil {
			t.Fatal(result.err)
		}
		if result := awaitTunResult(t, results); !errors.Is(result.err, io.ErrClosedPipe) {
			t.Fatalf("closed pending write: %+v", result)
		}
	})

	t.Run("close interrupts read and consumes late replacements", func(t *testing.T) {
		fd, _ := tunSocketPair(t)
		tun, err := NewFdTun(fd, "close", nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = tun.Close() })
		results := make(chan tunIOResult, 1)
		go func() {
			n, err := tun.Read(make([]byte, 64))
			results <- tunIOResult{n: n, err: err}
		}()
		select {
		case result := <-results:
			t.Fatalf("empty descriptor read did not block: %+v", result)
		case <-time.After(10 * time.Millisecond):
		}
		closed := make(chan tunIOResult, 1)
		go func() { closed <- tunIOResult{err: tun.Close()} }()
		if result := awaitTunResult(t, closed); result.err != nil {
			t.Fatal(result.err)
		}
		if result := awaitTunResult(t, results); result.n != 0 || !errors.Is(result.err, io.EOF) {
			t.Fatalf("closed pending read: %+v", result)
		}
		requireTunFDClosed(t, fd)
		if err := tun.Close(); err != nil {
			t.Fatalf("duplicate close: %v", err)
		}
		lateFD, _ := tunSocketPair(t)
		if err := tun.ReplaceFD(lateFD); !errors.Is(err, io.ErrClosedPipe) {
			t.Fatalf("late replacement: %v", err)
		}
		requireTunFDClosed(t, lateFD)
		if n, err := tun.Read(make([]byte, 64)); n != 0 || !errors.Is(err, io.EOF) {
			t.Fatalf("post-close read: n=%d error=%v", n, err)
		}
		if n, err := tun.Write([]byte{1}); n != 0 || !errors.Is(err, io.ErrClosedPipe) {
			t.Fatalf("post-close write: n=%d error=%v", n, err)
		}
	})

	t.Run("close discards queued descriptor input", func(t *testing.T) {
		fd, remote := tunSocketPair(t)
		tun, err := NewFdTun(fd, "queued", nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := unix.Write(remote, []byte{1, 2, 3}); err != nil {
			_ = tun.Close()
			t.Fatal(err)
		}
		_ = tun.Close()
		if n, err := tun.Read(make([]byte, 64)); n != 0 || !errors.Is(err, io.EOF) {
			t.Fatalf("queued post-close read: n=%d error=%v", n, err)
		}
	})

	t.Run("rejects and closes nonpollable descriptors", func(t *testing.T) {
		if _, err := NewFdTun(-1, "invalid", nil); err == nil {
			t.Fatal("negative descriptor accepted")
		}
		fd, err := unix.Open(filepath.Join(t.TempDir(), "regular"), unix.O_CREAT|unix.O_RDWR, 0600)
		if err != nil {
			t.Fatal(err)
		}
		if tun, err := NewFdTun(fd, "regular", nil); err == nil {
			_ = tun.Close()
			t.Fatal("nonpollable regular file accepted")
		}
		requireTunFDClosed(t, fd)
	})

	t.Run("route callback can replace descriptor", func(t *testing.T) {
		fd, _ := tunSocketPair(t)
		nextFD, nextRemote := tunSocketPair(t)
		var tun *FdTun
		failure := errors.New("native add failed")
		handler := adapterRouteHandler{
			configure: func(cidr string) error {
				if cidr != "10.200.0.1/24" {
					return errors.New("unexpected configuration")
				}
				return tun.ReplaceFD(nextFD)
			},
			add:    func(string) error { return failure },
			delete: func(string) error { return nil },
		}
		var err error
		tun, err = NewFdTun(fd, "callbacks", handler)
		if err != nil {
			_ = unix.Close(nextFD)
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = tun.Close() })
		results := make(chan tunIOResult, 1)
		go func() { results <- tunIOResult{err: tun.Configure("10.200.0.1/24")} }()
		if result := awaitTunResult(t, results); result.err != nil {
			t.Fatal(result.err)
		}
		requireTunFDClosed(t, fd)
		if err := tun.AddRoute("10.100.1.0/24"); !errors.Is(err, failure) {
			t.Fatalf("native route failure not propagated: %v", err)
		}
		if err := tun.DeleteRoute("10.100.1.0/24"); err != nil {
			t.Fatal(err)
		}
		if _, err := unix.Write(nextRemote, []byte{7}); err != nil {
			t.Fatal(err)
		}
		go func() {
			packet := make([]byte, 64)
			n, err := tun.Read(packet)
			results <- tunIOResult{packet: packet[:n], n: n, err: err}
		}()
		if result := awaitTunResult(t, results); result.err != nil || !bytes.Equal(result.packet, []byte{7}) {
			t.Fatalf("callback replacement packet: %+v", result)
		}
	})
}
