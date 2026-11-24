package api

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kevinpthorne/p2p-vpn/pkg/pki"
	"github.com/kevinpthorne/p2p-vpn/pkg/vpn"
	"github.com/libp2p/go-libp2p/core/peer"
)

const lifecycleDataKey = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"

func lifecycleServer(t *testing.T) *Server {
	t.Helper()
	oldDir, err := vpn.GetDataDir()
	if err != nil {
		t.Fatal(err)
	}
	oldCA, oldSig := pki.CAPubKey, pki.NodeSignature
	vpn.SetDataDir(t.TempDir())
	s := NewServer()
	t.Cleanup(func() {
		if err := s.Stop(); err != nil {
			t.Errorf("stop: %v", err)
		}
		vpn.SetDataDir(oldDir)
		pki.CAPubKey, pki.NodeSignature = oldCA, oldSig
	})
	return s
}

func lifecycleProfile() Profile {
	return Profile{ID: "client", Name: "Client", Mode: "endpoint", ClusterID: "api-lifecycle", TunIP: "10.200.0.2/24", DryRun: true, DataKey: lifecycleDataKey, DisableIPAuth: true}
}

type lifecycleRoutes struct {
	configureError error
	failDelete     bool
	installed      map[string]bool
	observe        func()
}

func (r *lifecycleRoutes) OnConfigure(string) error {
	if r.observe != nil {
		r.observe()
	}
	return r.configureError
}
func (r *lifecycleRoutes) OnAddRoute(cidr string) error {
	if r.observe != nil {
		r.observe()
	}
	r.installed[cidr] = true
	return nil
}
func (r *lifecycleRoutes) OnDeleteRoute(cidr string) error {
	if r.observe != nil {
		r.observe()
	}
	if r.failDelete {
		return errors.New("route delete rejected")
	}
	delete(r.installed, cidr)
	return nil
}

func TestFailedConnectReturnsBeforeDeadline(t *testing.T) {
	s := lifecycleServer(t)
	p := lifecycleProfile()
	if err := s.saveProfiles(ProfileList{Profiles: []Profile{p}}); err != nil {
		t.Fatal(err)
	}
	routes := &lifecycleRoutes{configureError: errors.New("configure rejected")}
	var cleaned atomic.Int32
	var tun *vpn.ChannelTun
	if err := s.SetTunFactory(func(Profile) (vpn.TunInterface, func(), error) {
		tun = vpn.NewChannelTun("startup-failure", routes)
		return tun, func() { cleaned.Add(1) }, nil
	}); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/connect", strings.NewReader(`{"profile_id":"client"}`))
	done := make(chan struct{})
	go func() { s.handleConnect(w, r); close(done) }()
	select {
	case <-done:
		if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "configure rejected") {
			t.Fatalf("status %d: %s", w.Code, w.Body.String())
		}
	case <-time.After(3 * time.Second):
		t.Fatal("failed connect deadlocked instead of returning startup error")
	}
	if s.CurrentNode() != nil || cleaned.Load() != 1 {
		t.Fatal("failed startup published session or leaked factory cleanup")
	}
	if _, err := tun.ReadPacket(); !errors.Is(err, io.EOF) {
		t.Fatalf("failed adapter remains open: %v", err)
	}
	status, err := s.Status()
	if err != nil || status["connected"] != false {
		t.Fatalf("failed session status: %v, %v", status, err)
	}
}

func TestNativeFactoryRejectionDoesNotFallBack(t *testing.T) {
	for _, returnsAdapter := range []bool{false, true} {
		t.Run(fmt.Sprint(returnsAdapter), func(t *testing.T) {
			s := lifecycleServer(t)
			p := lifecycleProfile()
			if err := s.saveProfiles(ProfileList{Profiles: []Profile{p}}); err != nil {
				t.Fatal(err)
			}
			var cleaned atomic.Int32
			tun := vpn.NewChannelTun("rejected", nil)
			if err := s.SetTunFactory(func(Profile) (vpn.TunInterface, func(), error) {
				if returnsAdapter {
					return tun, func() { cleaned.Add(1) }, errors.New("permission denied")
				}
				return nil, func() { cleaned.Add(1) }, nil
			}); err != nil {
				t.Fatal(err)
			}
			if err := s.ConnectProfile(context.Background(), p.ID); err == nil {
				t.Fatal("factory rejection fell back to mock/desktop TUN")
			}
			if s.CurrentNode() != nil || cleaned.Load() != 1 {
				t.Fatal("factory rollback did not complete")
			}
			if returnsAdapter {
				if _, err := tun.ReadPacket(); !errors.Is(err, io.EOF) {
					t.Fatalf("rejected adapter not closed: %v", err)
				}
			} else {
				tun.Close()
			}
		})
	}
}

func TestHTTPStartFailureRestartAndSSEStop(t *testing.T) {
	s := lifecycleServer(t)
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	port := occupied.Addr().(*net.TCPAddr).Port
	if err := s.Start("127.0.0.1", port, "", "", false); err == nil {
		t.Fatal("occupied listener did not fail synchronously")
	}
	if err := s.Start("127.0.0.1", 0, "missing-certificate", "missing-key", false); err == nil {
		t.Fatal("invalid TLS did not fail synchronously")
	}
	if err := s.Start("127.0.0.1", 0, "", "missing-key", false); err == nil {
		t.Fatal("incomplete TLS configuration accepted")
	}
	if err := s.Start("127.0.0.1", 0, "", "", false); err != nil {
		t.Fatal(err)
	}
	address := s.generation.http.Addr
	if err := s.Start("127.0.0.1", 0, "", "", false); err == nil {
		t.Fatal("second live listener accepted")
	}
	client := &http.Client{Timeout: 4 * time.Second}
	response, err := client.Get("http://" + address + "/api/logs")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("SSE: %s", response.Status)
	}
	streamDone := make(chan error, 1)
	go func() { _, err := io.Copy(io.Discard, response.Body); streamDone <- err }()
	waitDone := make(chan error, 1)
	go func() { waitDone <- s.Wait() }()
	if err := s.Stop(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-streamDone:
	case <-time.After(time.Second):
		t.Fatal("Stop left SSE open")
	}
	select {
	case err := <-waitDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("Wait did not join listener")
	}
	if err := s.Stop(); err != nil {
		t.Fatal(err)
	}
	_, portText, err := net.SplitHostPort(address)
	if err != nil {
		t.Fatal(err)
	}
	var originalPort int
	fmt.Sscan(portText, &originalPort)
	if err := s.Start("127.0.0.1", originalPort, "", "", false); err != nil {
		t.Fatalf("same-port restart: %v", err)
	}
	status, err := client.Get("http://" + address + "/api/status")
	if err != nil {
		t.Fatal(err)
	}
	status.Body.Close()
	if status.StatusCode != http.StatusOK {
		t.Fatalf("restarted status: %s", status.Status)
	}
	if err := s.SetTunFactory(nil); err == nil {
		t.Fatal("factory changed after initialization")
	}
	if err := s.SetHostNetworkOptions(nil); err == nil {
		t.Fatal("network protection changed after initialization")
	}
	if err := s.SetOnRoutesChanged(nil); err == nil {
		t.Fatal("route observer changed after initialization")
	}
}

func TestLogBrokerFullHistoryDoesNotBlockSubscribe(t *testing.T) {
	b := &LogBroker{subscribers: make(map[chan string]bool), maxHistory: 500}
	for i := range 700 {
		b.Write([]byte(fmt.Sprint(i)))
	}
	done := make(chan chan string, 1)
	go func() { done <- b.Subscribe() }()
	var subscription chan string
	select {
	case subscription = <-done:
	case <-time.After(time.Second):
		t.Fatal("history blocked subscription under broker mutex")
	}
	defer b.Unsubscribe(subscription)
	for i := 200; i < 700; i++ {
		if got := <-subscription; got != fmt.Sprint(i) {
			t.Fatalf("history %d = %s", i, got)
		}
	}
}

func TestDisconnectedStatusUsesSelectedProfileAndEmptyArrays(t *testing.T) {
	s := lifecycleServer(t)
	status, err := s.Status()
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"endpoints", "relays", "ignored_subnets"} {
		if reflect.ValueOf(status[key]).IsNil() {
			t.Fatalf("%s is null", key)
		}
	}
	p := lifecycleProfile()
	p.IgnoredSubnets, p.AcceptExitNode = []string{"10.100.1.0/24"}, true
	if err := s.saveProfiles(ProfileList{Profiles: []Profile{p}}); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	s.SelectedProfileID = p.ID
	s.mu.Unlock()
	status, err = s.Status()
	if err != nil {
		t.Fatal(err)
	}
	if status["active_profile_id"] != p.ID || status["virtual_ip"] != p.TunIP || status["accept_exit_node"] != true || !reflect.DeepEqual(status["ignored_subnets"], p.IgnoredSubnets) {
		t.Fatalf("selected profile status: %v", status)
	}
}

func TestRouteSelectionRejectsInvalidPolicyWithoutWrites(t *testing.T) {
	s := lifecycleServer(t)
	p := lifecycleProfile()
	if err := s.saveProfiles(ProfileList{Profiles: []Profile{p}}); err != nil {
		t.Fatal(err)
	}
	path, err := s.getProfilesFilePath()
	if err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, payload := range []string{
		`{"profile_id":"client","ignored_subnets":["::/0"],"accept_exit_node":true}`,
		`{"profile_id":"client","ignored_subnets":["bad"],"accept_exit_node":false}`,
		`{"profile_id":"client","ignored_subnets":[],"accept_exit_node":false,"extra":1}`,
	} {
		w := httptest.NewRecorder()
		s.handleRoutesSelect(w, httptest.NewRequest(http.MethodPost, "/api/routes/select", strings.NewReader(payload)))
		if w.Code != http.StatusBadRequest {
			t.Fatalf("invalid policy: %d %s", w.Code, w.Body.String())
		}
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatal("invalid policy changed saved profiles")
	}
	if filepath.Dir(path) != s.dataDir {
		t.Fatal("profiles escaped server data root")
	}
}

func TestSSERequestCancellation(t *testing.T) {
	s := lifecycleServer(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan struct{})
	go func() {
		s.handleSSELogs(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/api/logs", nil).WithContext(ctx))
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("SSE ignored request cancellation")
	}
}

func TestRunningSnapshotSelectionAndReconnectSpeeds(t *testing.T) {
	s := lifecycleServer(t)
	p := lifecycleProfile()
	p.RelayAddrs = []string{}
	p.IgnoredSubnets = []string{"10.99.0.0/16"}
	second := cloneProfile(p)
	second.ID, second.Name = "next", "Next connection"
	if err := s.saveProfiles(ProfileList{Profiles: []Profile{p, second}}); err != nil {
		t.Fatal(err)
	}
	var cleanupCount atomic.Int32
	var observerCount atomic.Int32
	if err := s.SetOnRoutesChanged(func() {
		observerCount.Add(1)
		if _, err := s.Status(); err != nil {
			t.Errorf("route observer cannot read status: %v", err)
		}
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetHostNetworkOptions(&vpn.HostNetworkOptions{ListenIP: "127.0.0.1"}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetTunFactory(func(copy Profile) (vpn.TunInterface, func(), error) {
		copy.Name = "factory cannot edit snapshot"
		copy.IgnoredSubnets[0] = "0.0.0.0/0"
		return vpn.NewChannelTun("running-client", nil), func() { cleanupCount.Add(1) }, nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.ConnectProfile(context.Background(), p.ID); err != nil {
		t.Fatal(err)
	}
	node := s.CurrentNode()
	if node == nil || node.Config.NetworkOptions == nil || node.Config.NetworkOptions.ListenIP != "127.0.0.1" {
		t.Fatal("shared connect did not inject native host options")
	}
	if !reflect.DeepEqual(node.Config.IgnoredSubnets, p.IgnoredSubnets) {
		t.Fatal("factory mutated the profile policy through a shared slice")
	}
	if err := node.RoutingTable.RegisterPeer(peer.ID("gateway"), "10.200.0.1", []string{"10.100.1.0/24"}, node.Tun); err != nil {
		t.Fatal(err)
	}
	if observerCount.Load() == 0 {
		t.Fatal("shared connect dropped the native route observer")
	}
	selectWriter := httptest.NewRecorder()
	s.handleProfilesActive(selectWriter, httptest.NewRequest(http.MethodPost, "/api/profiles/active", strings.NewReader(`{"profile_id":"next"}`)))
	if selectWriter.Code != http.StatusOK {
		t.Fatalf("selection: %d %s", selectWriter.Code, selectWriter.Body.String())
	}
	edited := cloneProfile(p)
	edited.Name, edited.AcceptExitNode = "Saved edit", true
	if err := s.saveProfiles(ProfileList{Profiles: []Profile{edited, second}}); err != nil {
		t.Fatal(err)
	}
	status, err := s.Status()
	if err != nil {
		t.Fatal(err)
	}
	if status["active_profile_id"] != p.ID || status["active_profile"] != p.Name || status["accept_exit_node"] != false {
		t.Fatalf("saved edit/selection changed running snapshot: %v", status)
	}
	s.mu.Lock()
	s.lastRxBytes, s.lastTxBytes = ^uint64(0), ^uint64(0)
	s.currentDownSpeed, s.currentUpSpeed = 100, 100
	s.mu.Unlock()
	if err := s.Disconnect(); err != nil {
		t.Fatal(err)
	}
	status, err = s.Status()
	if err != nil {
		t.Fatal(err)
	}
	if status["active_profile_id"] != second.ID || status["down_speed_bps"] != float64(0) || status["up_speed_bps"] != float64(0) {
		t.Fatalf("disconnected selection/speed: %v", status)
	}
	if err := s.ConnectProfile(context.Background(), second.ID); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	if s.lastRxBytes != 0 || s.lastTxBytes != 0 || s.currentDownSpeed != 0 || s.currentUpSpeed != 0 {
		t.Error("reconnect retained previous bandwidth baseline")
	}
	s.mu.Unlock()
	if err := s.Disconnect(); err != nil {
		t.Fatal(err)
	}
	if cleanupCount.Load() != 2 {
		t.Fatalf("factory cleanup count: %d", cleanupCount.Load())
	}
}

func TestLiveRouteFailureDoesNotPersistOrPublish(t *testing.T) {
	s := lifecycleServer(t)
	p := lifecycleProfile()
	if err := s.saveProfiles(ProfileList{Profiles: []Profile{p}}); err != nil {
		t.Fatal(err)
	}
	routes := &lifecycleRoutes{installed: make(map[string]bool)}
	tun := vpn.NewChannelTun("reject-policy", routes)
	node := vpn.NewNode(vpn.NodeConfig{})
	node.Tun, node.RoutingTable = tun, vpn.NewRoutingTable()
	if err := node.RoutingTable.RegisterPeer(peer.ID("gateway"), "10.200.0.1", []string{"10.100.1.0/24"}, tun); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	s.ActiveNode, s.ActiveProfile = node, &p
	s.UptimeStart = time.Now()
	s.mu.Unlock()
	routes.failDelete = true
	w := httptest.NewRecorder()
	s.handleRoutesSelect(w, httptest.NewRequest(http.MethodPost, "/api/routes/select", strings.NewReader(`{"profile_id":"client","ignored_subnets":["10.100.1.0/24"],"accept_exit_node":true}`)))
	routes.failDelete = false
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("route failure reported success: %d %s", w.Code, w.Body.String())
	}
	saved, err := s.Profile(p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if saved.AcceptExitNode || len(saved.IgnoredSubnets) != 0 {
		t.Fatal("route failure changed saved policy")
	}
	status, err := s.Status()
	if err != nil {
		t.Fatal(err)
	}
	if status["accept_exit_node"] != false || len(status["ignored_subnets"].([]string)) != 0 {
		t.Fatal("route failure published running metadata")
	}
	if !routes.installed["10.100.1.0/24"] || !node.RoutingTable.ShouldAcceptSubnet("10.100.1.0/24") {
		t.Fatal("failed mutation did not retain previous live route")
	}
	endpoints := status["endpoints"].([]map[string]interface{})
	if len(endpoints) != 1 || endpoints[0]["latency_ms"] != -1 {
		t.Fatalf("unknown peer latency was fabricated: %v", endpoints)
	}
}

func TestHTTPStopForcesCloseAfterGraceDeadline(t *testing.T) {
	s := lifecycleServer(t)
	entered, release, exited := make(chan struct{}), make(chan struct{}), make(chan struct{})
	s.Handler().(*http.ServeMux).HandleFunc("/blocked", func(w http.ResponseWriter, r *http.Request) {
		close(entered)
		defer close(exited)
		<-release // Deliberately model an uncooperative HTTP connection.
	})
	defer close(release)
	if err := s.Start("127.0.0.1", 0, "", "", false); err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Timeout: 8 * time.Second}
	clientDone := make(chan error, 1)
	go func() {
		response, err := client.Get("http://" + s.generation.http.Addr + "/blocked")
		if response != nil {
			response.Body.Close()
		}
		clientDone <- err
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("request did not reach handler")
	}
	started := time.Now()
	if err := s.Stop(); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("forced shutdown error: %v", err)
	}
	elapsed := time.Since(started)
	if elapsed < 5*time.Second || elapsed > 7*time.Second {
		t.Fatalf("shutdown did not use bounded five-second grace: %s", elapsed)
	}
	select {
	case err := <-clientDone:
		if err == nil {
			t.Fatal("forced shutdown did not close blocked connection")
		}
	case <-time.After(time.Second):
		t.Fatal("forced close left client connected")
	}
	// Deferred release lets the artificial handler finish without weakening the
	// assertion that Stop forcibly closed its connection first.
	t.Cleanup(func() {
		select {
		case <-exited:
		case <-time.After(time.Second):
			t.Error("test handler did not exit")
		}
	})
}

func TestHandlerOnlySessionReportsBandwidth(t *testing.T) {
	s := lifecycleServer(t)
	p := lifecycleProfile()
	if err := s.saveProfiles(ProfileList{Profiles: []Profile{p}}); err != nil {
		t.Fatal(err)
	}
	handler := s.Handler() // Native owners serve this without Server.Start.
	if err := s.ConnectProfile(context.Background(), p.ID); err != nil {
		t.Fatal(err)
	}
	atomic.StoreUint64(&s.CurrentNode().TxBytes, 4096)
	deadline := time.NewTimer(4 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for {
		state, err := s.Status()
		if err != nil {
			t.Fatal(err)
		}
		if state["up_speed_bps"].(float64) > 0 {
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/status", nil))
			if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"connected":true`) {
				t.Fatalf("native handler status: %d %s", w.Code, w.Body.String())
			}
			break
		}
		select {
		case <-deadline.C:
			t.Fatal("native handler session never sampled transferred bytes")
		case <-ticker.C:
		}
	}
	if err := s.Disconnect(); err != nil {
		t.Fatal(err)
	}
	state, err := s.Status()
	if err != nil || state["up_speed_bps"] != float64(0) {
		t.Fatalf("disconnect retained bandwidth: %v, %v", state, err)
	}
}
