//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd

package mobile

import (
	"bytes"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func mobileFD(t *testing.T) (int, int) {
	t.Helper()
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(pair[1]) })
	return pair[0], pair[1]
}

func closedFD(t *testing.T, fd int) {
	t.Helper()
	if _, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); !errors.Is(err, unix.EBADF) {
		t.Fatalf("descriptor ownership not consumed: fd=%d err=%v", fd, err)
	}
}

func TestAndroidReplacementDuringConfigureKeepsStableNode(t *testing.T) {
	callback := &testCallback{}
	e := mobileTestEngine(t, callback)
	p := saveProfile(t, e, basicProfile())
	initial, _ := mobileFD(t)
	replacement, remote := mobileFD(t)
	callback.configure = func(string) error {
		result := make(chan error, 1)
		go func() { result <- e.ReplaceAndroidTun(replacement) }()
		select {
		case err := <-result:
			if err != nil {
				return err
			}
			// Check before host startup can reuse the old descriptor number.
			if _, err := unix.FcntlInt(uintptr(initial), unix.F_GETFD, 0); !errors.Is(err, unix.EBADF) {
				return errors.New("replacement retained the original descriptor")
			}
			return nil
		case <-time.After(time.Second):
			return errors.New("replacement blocked behind startup lifecycle")
		}
	}
	attached := make(chan error, 1)
	go func() { attached <- e.AttachAndroidTun(initial, p.ID) }()
	select {
	case err := <-attached:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("synchronous startup replacement deadlocked")
	}
	node := e.currentServer().CurrentNode()
	adapter := e.fd
	if node == nil || node.Tun != adapter {
		t.Fatal("native node does not own the stable adapter")
	}
	peerID := node.Host.ID()
	next, nextRemote := mobileFD(t)
	if err := e.ReplaceAndroidTun(next); err != nil {
		t.Fatal(err)
	}
	closedFD(t, replacement)
	if e.currentServer().CurrentNode() != node || e.fd != adapter || node.Host.ID() != peerID {
		t.Fatal("handover recreated the VPN node or adapter")
	}
	packet := make([]byte, 20)
	packet[0], packet[3] = 0x45, 20
	if _, err := adapter.Write(packet); err != nil {
		t.Fatal(err)
	}
	if err := unix.SetNonblock(nextRemote, true); err != nil {
		t.Fatal(err)
	}
	buffer := make([]byte, 64)
	n, err := unix.Read(nextRemote, buffer)
	if err != nil || !bytes.Equal(buffer[:max(n, 0)], packet) {
		t.Fatalf("replacement did not carry outbound packet: %v %v", buffer[:max(n, 0)], err)
	}
	_ = remote
	if err := e.StopTunnel(); err != nil {
		t.Fatal(err)
	}
	closedFD(t, next)
	late, _ := mobileFD(t)
	if err := e.ReplaceAndroidTun(late); err == nil {
		t.Fatal("late handover accepted")
	}
	closedFD(t, late)
	callback.mu.Lock()
	connected := callback.connected
	callback.mu.Unlock()
	if connected {
		t.Fatal("stop left native observer connected")
	}
}

func TestAndroidRejectedAttachAlwaysConsumesFD(t *testing.T) {
	e := mobileTestEngine(t, &testCallback{})
	missing, _ := mobileFD(t)
	if err := e.AttachAndroidTun(missing, "missing"); err == nil {
		t.Fatal("missing profile accepted")
	}
	closedFD(t, missing)
	p := basicProfile()
	p.DataKey = ""
	p = saveProfile(t, e, p)
	failed, _ := mobileFD(t)
	if err := e.AttachAndroidTun(failed, p.ID); err == nil {
		t.Fatal("invalid profile started")
	}
	closedFD(t, failed)
	if e.currentServer().CurrentNode() != nil || e.fd != nil {
		t.Fatal("failed start retained a session")
	}
	if err := e.StopAPIServer(); err != nil {
		t.Fatal(err)
	}
	stopped, _ := mobileFD(t)
	if err := e.AttachAndroidTun(stopped, p.ID); err == nil {
		t.Fatal("stopped engine accepted TUN")
	}
	closedFD(t, stopped)
}

func TestAndroidSocketProtectionFailurePropagates(t *testing.T) {
	var calls atomic.Int32
	e := mobileTestEngine(t, &testCallback{protect: func(int) bool { calls.Add(1); return false }})
	p := saveProfile(t, e, basicProfile())
	fd, _ := mobileFD(t)
	if err := e.AttachAndroidTun(fd, p.ID); err == nil {
		t.Fatal("node started despite rejected underlay protection")
	}
	if calls.Load() == 0 {
		t.Fatal("native protection was not invoked for host sockets")
	}
	closedFD(t, fd)
	if e.currentServer().CurrentNode() != nil {
		t.Fatal("failed protection published a connected node")
	}
}
