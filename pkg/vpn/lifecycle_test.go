package vpn

import (
	"context"
	"io"
	"testing"
	"time"
)

func TestCanceledNodeStopClosesTun(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	tun := NewMockTun("cancel-regression")
	d := &Node{ctx: ctx, cancel: cancel, Tun: tun}
	cancel()
	if err := d.Stop(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := tun.Read(make([]byte, 64)); done <- err }()
	select {
	case err := <-done:
		if err != io.EOF {
			t.Fatalf("closed TUN read: %v", err)
		}
	case <-time.After(time.Second):
		_ = tun.Close()
		t.Fatal("canceled node leaked its TUN; read remained blocked")
	}
}
