package mobile

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/kevinpthorne/p2p-vpn/pkg/api"
	"github.com/kevinpthorne/p2p-vpn/pkg/pki"
	"github.com/kevinpthorne/p2p-vpn/pkg/vpn"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
)

type testCallback struct {
	configure func(string) error
	protect   func(int) bool
	mu        sync.Mutex
	connected bool
}

func (c *testCallback) OnConfigure(ip string) error {
	if c.configure != nil {
		return c.configure(ip)
	}
	return nil
}
func (*testCallback) OnAddRoute(string) error    { return nil }
func (*testCallback) OnDeleteRoute(string) error { return nil }
func (c *testCallback) ProtectSocket(fd int) bool {
	if c.protect != nil {
		return c.protect(fd)
	}
	return true
}
func (c *testCallback) OnStatusChanged(connected bool, name, ip string) {
	c.mu.Lock()
	c.connected = connected
	c.mu.Unlock()
}

type testBridge struct{ request func(string) (string, error) }

func (b testBridge) Request(message string) (string, error) { return b.request(message) }

func mobileTestEngine(t *testing.T, cb PlatformTunCallback) *Engine {
	t.Helper()
	oldRoot, err := vpn.GetDataDir()
	if err != nil {
		t.Fatal(err)
	}
	oldCA, oldSignature := pki.CAPubKey, pki.NodeSignature
	e, err := NewEngine(t.TempDir(), cb)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := e.StopAPIServer(); err != nil {
			t.Error(err)
		}
		vpn.SetDataDir(oldRoot)
		pki.CAPubKey, pki.NodeSignature = oldCA, oldSignature
	})
	return e
}

func request(t *testing.T, handler http.Handler, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var data []byte
	if body != nil {
		var err error
		data, err = json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(method, path, bytes.NewReader(data)))
	return w
}

func saveProfile(t *testing.T, e *Engine, p api.Profile) api.Profile {
	t.Helper()
	w := request(t, nativeHandler(e.currentServer()), http.MethodPost, "/api/profiles", p)
	if w.Code != http.StatusOK {
		t.Fatalf("save profile: %d %s", w.Code, w.Body.String())
	}
	var reply struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &reply); err != nil {
		t.Fatal(err)
	}
	p.ID = reply.ID
	return p
}

func basicProfile() api.Profile {
	return api.Profile{Name: "Mobile regression", Mode: "endpoint", ClusterID: "mobile-test", TunIP: "10.200.0.2/24", DataKey: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", DisableIPAuth: true}
}

func TestMobileHTTPRequiresNativeLifecycle(t *testing.T) {
	e := mobileTestEngine(t, &testCallback{})
	handler := nativeHandler(e.currentServer())
	for _, path := range []string{"/api/connect", "/api/disconnect"} {
		w := request(t, handler, http.MethodPost, path, map[string]string{"profile_id": "missing"})
		if w.Code != http.StatusConflict {
			t.Fatalf("%s returned %d", path, w.Code)
		}
	}
	if w := request(t, handler, http.MethodGet, "/api/status", nil); w.Code != http.StatusOK {
		t.Fatal(w.Body.String())
	}
	p := saveProfile(t, e, basicProfile())
	encoded, err := e.ProfileJSON(p.ID)
	if err != nil {
		t.Fatal(err)
	}
	var got api.Profile
	if err := json.Unmarshal([]byte(encoded), &got); err != nil || got.ID != p.ID {
		t.Fatalf("profile roundtrip: %s %v", encoded, err)
	}
	if e.currentServer().CurrentNode() != nil {
		t.Fatal("HTTP or profile lookup created a local node")
	}
}

func TestNativeAPIListenerRestartAndLoopback(t *testing.T) {
	e := mobileTestEngine(t, &testCallback{})
	if err := e.StartAPIServer(0); err != nil {
		t.Fatal(err)
	}
	e.mu.Lock()
	address := e.httpServer.Addr
	e.mu.Unlock()
	host, _, err := net.SplitHostPort(address)
	if err != nil || host != "127.0.0.1" {
		t.Fatalf("listener escaped loopback: %q %v", address, err)
	}
	client := &http.Client{Timeout: time.Second}
	response, err := client.Post("http://"+address+"/api/connect", "application/json", bytes.NewBufferString(`{"profile_id":"missing"}`))
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusConflict {
		t.Fatalf("real listener bypassed native lifecycle: %d", response.StatusCode)
	}
	if err := e.StartAPIServer(0); err == nil {
		t.Fatal("duplicate listener accepted")
	}
	if err := e.StopAPIServer(); err != nil {
		t.Fatal(err)
	}
	if err := e.StartAPIServer(0); err != nil {
		t.Fatal(err)
	}
	if err := e.StopAPIServer(); err != nil {
		t.Fatal(err)
	}
}

func TestRuntimeBridgeCancellation(t *testing.T) {
	release := make(chan struct{})
	started := make(chan struct{})
	bridge := runtimeBridge{bridge: testBridge{request: func(string) (string, error) { close(started); <-release; return "late", nil }}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { _, err := bridge.Request(ctx, "request"); done <- err }()
	<-started
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("bridge ignored cancellation")
	}
	close(release)
}

func TestChannelBoundaryIPv4AndStop(t *testing.T) {
	e := mobileTestEngine(t, &testCallback{})
	tun := vpn.NewChannelTun("boundary-test", nil)
	e.mu.Lock()
	e.channel, e.adapter = tun, tun
	e.mu.Unlock()
	ipv4 := make([]byte, 20)
	ipv4[0], ipv4[3] = 0x45, 20
	if _, err := tun.Write([]byte{0x60, 0, 0, 0}); err != nil {
		t.Fatal(err)
	}
	if _, err := tun.Write(ipv4); err != nil {
		t.Fatal(err)
	}
	packet, err := e.ReadOutboundPacket()
	if err != nil || !bytes.Equal(packet, ipv4) {
		t.Fatalf("outbound: %v %v", packet, err)
	}
	if err := e.WriteInboundPacket([]byte{0x60}); err != nil {
		t.Fatal(err)
	}
	if err := e.WriteInboundPacket(ipv4); err != nil {
		t.Fatal(err)
	}
	buffer := make([]byte, 64)
	n, err := tun.Read(buffer)
	if err != nil || !bytes.Equal(buffer[:n], ipv4) {
		t.Fatalf("inbound: %v %v", buffer[:n], err)
	}
	blocked := make(chan error, 1)
	go func() { _, err := e.ReadOutboundPacket(); blocked <- err }()
	if err := e.StopTunnel(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-blocked:
		if !errors.Is(err, io.EOF) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("stop did not wake packet read")
	}
	if err := e.WriteInboundPacket(ipv4); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal(err)
	}
}

func TestManagementEngineNeverStartsLocalNode(t *testing.T) {
	oldRoot, err := vpn.GetDataDir()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { vpn.SetDataDir(oldRoot) })
	e, err := NewIOSManagementEngine(t.TempDir(), testBridge{request: func(string) (string, error) { return "", errors.New("provider unavailable") }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := e.StopAPIServer(); err != nil {
			t.Error(err)
		}
	})
	if err := e.StopTunnel(); err == nil {
		t.Fatal("management stop bypassed OS provider lifecycle")
	}
	if _, err := e.HandleRuntimeMessage(`{}`); err == nil {
		t.Fatal("management engine accepted provider request")
	}
	if e.currentServer().CurrentNode() != nil {
		t.Fatal("management engine owns a node")
	}
}

func TestSnapshotRejectsTraversalSymlinksAndWrongRevision(t *testing.T) {
	e := mobileTestEngine(t, &testCallback{})
	p := saveProfile(t, e, basicProfile())
	descriptor, err := e.PrepareIOSProfile(p.ID)
	if err != nil {
		t.Fatal(err)
	}
	var d snapshotDescriptor
	if err := json.Unmarshal([]byte(descriptor), &d); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"../outside.json", filepath.Join(e.root, d.SnapshotPath), "profiles.json"} {
		if err := e.StartIOSPacketTunnelSnapshot(path, d.Revision); err == nil {
			t.Fatalf("accepted snapshot path %q", path)
		}
	}
	if err := e.StartIOSPacketTunnelSnapshot(d.SnapshotPath, "wrong"); err == nil {
		t.Fatal("accepted wrong revision")
	}
	link := filepath.Join(e.root, "ios-sessions", "link.json")
	if err := os.Symlink(filepath.Join(e.root, d.SnapshotPath), link); err != nil {
		t.Fatal(err)
	}
	if err := e.StartIOSPacketTunnelSnapshot("ios-sessions/link.json", d.Revision); err == nil {
		t.Fatal("accepted symbolic-link snapshot")
	}
	if _, err := os.Stat(filepath.Join(e.root, "ios-runtime")); !os.IsNotExist(err) {
		t.Fatalf("rejected snapshot created runtime material: %v", err)
	}
}

func TestStopTunnelCancelsProviderStartup(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := listener.Accept()
		if err == nil {
			accepted <- conn
		}
	}()
	key, _, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id, err := peer.IDFromPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	e := mobileTestEngine(t, &testCallback{})
	p := basicProfile()
	p.RelayAddrs = []string{fmt.Sprintf("/ip4/127.0.0.1/tcp/%d/p2p/%s", listener.Addr().(*net.TCPAddr).Port, id)}
	p = saveProfile(t, e, p)
	prepared, err := e.PrepareIOSProfile(p.ID)
	if err != nil {
		t.Fatal(err)
	}
	var descriptor snapshotDescriptor
	if err := json.Unmarshal([]byte(prepared), &descriptor); err != nil {
		t.Fatal(err)
	}
	started := make(chan error, 1)
	go func() { started <- e.StartIOSPacketTunnelSnapshot(descriptor.SnapshotPath, descriptor.Revision) }()
	var conn net.Conn
	select {
	case conn = <-accepted:
		defer conn.Close()
	case err := <-started:
		t.Fatalf("startup returned before reaching the stalled peer: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("startup did not dial the fixture")
	}
	stopped := make(chan error, 1)
	go func() { stopped <- e.StopTunnel() }()
	select {
	case err := <-stopped:
		if err != nil {
			t.Errorf("stop: %v", err)
		}
	case <-time.After(time.Second):
		t.Error("stop could not interrupt the pending peer handshake")
		// Bound the failing-before case and let all owned workers retire.
		conn.Close()
		select {
		case <-stopped:
		case <-time.After(3 * time.Second):
			t.Fatal("stop did not finish after releasing the stalled peer")
		}
	}
	select {
	case err := <-started:
		if err == nil {
			t.Error("cancelled startup reported success")
		}
	case <-time.After(time.Second):
		t.Fatal("cancelled startup did not return")
	}
	if e.currentServer().CurrentNode() != nil {
		t.Fatal("cancelled startup published a node")
	}
}
