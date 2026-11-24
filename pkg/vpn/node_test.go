package vpn

import (
	"context"
	"io"
	"os"
	"testing"
	"time"
)

func TestNodeStartStop(t *testing.T) {
	oldRoot, err := GetDataDir()
	if err != nil {
		t.Fatal(err)
	}
	SetDataDir(t.TempDir())
	t.Cleanup(func() { SetDataDir(oldRoot) })
	keyPath, err := ResolveKeyPath("test-datakey.hex", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"), 0600); err != nil {
		t.Fatal(err)
	}
	identPath, err := ResolveKeyPath("test-identity.key", "")
	if err != nil {
		t.Fatal(err)
	}

	cfg := NodeConfig{
		Mode:         "endpoint",
		ClusterID:    "test-cluster",
		Port:         0, // Random port
		TunIP:        "10.200.0.1/24",
		DryRun:       true, // Uses MockTun
		DataKeyPath:  keyPath,
		IdentityPath: identPath,
	}

	d := NewNode(cfg)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	err = d.Start(ctx)
	if err != nil {
		t.Fatalf("Node failed to start: %v", err)
	}

	// Verify Host and Tun are set up
	if d.Host == nil {
		t.Fatal("Node Host was not initialized")
	}
	if d.Tun == nil {
		t.Fatal("Node Tun interface was not initialized")
	}

	closed := make(chan error, 1)
	go func() { _, err := d.Tun.Read(make([]byte, 64)); closed <- err }()
	cancel()
	select {
	case err := <-closed:
		if err != io.EOF {
			t.Fatalf("canceled TUN read: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("parent cancellation did not close TUN")
	}
	// Stop joins the asynchronous cleanup, including host and owned workers.
	err = d.Stop()
	if err != nil {
		t.Errorf("Node Stop returned error: %v", err)
	}
}
