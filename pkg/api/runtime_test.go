package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/kevinpthorne/p2p-vpn/pkg/vpn"
)

type delegateClientFunc func(context.Context, string) (string, error)

func (f delegateClientFunc) Request(ctx context.Context, message string) (string, error) {
	return f(ctx, message)
}

func runtimeTestReply(req runtimeRequest, result any) string {
	data, _ := json.Marshal(result)
	reply, _ := json.Marshal(runtimeResponse{Version: req.Version, RequestID: req.RequestID, SessionID: req.SessionID, Success: true, Result: data})
	return string(reply)
}

func dispatchRuntime(t *testing.T, s *Server, request runtimeRequest) runtimeResponse {
	t.Helper()
	data, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	message, err := s.HandleRuntimeMessage(string(data))
	if err != nil {
		t.Fatal(err)
	}
	var response runtimeResponse
	if err := json.Unmarshal([]byte(message), &response); err != nil {
		t.Fatal(err)
	}
	if response.Version != request.Version || response.RequestID != request.RequestID {
		t.Fatalf("uncorrelated response: %+v", response)
	}
	return response
}

func runtimeNodeFixture(t *testing.T) (*Server, *profileRouteObserver, Profile) {
	t.Helper()
	s := profileTestServer(t)
	writer := log.Writer()
	t.Cleanup(func() { log.SetOutput(writer) })
	observer := &profileRouteObserver{routes: map[string]bool{}}
	if err := s.SetTunFactory(func(Profile) (vpn.TunInterface, func(), error) {
		return vpn.NewChannelTun("runtime", observer), nil, nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetRuntimeSession("session-one", "revision-one"); err != nil {
		t.Fatal(err)
	}
	profile := lifecycleProfile()
	if err := s.saveProfiles(ProfileList{Profiles: []Profile{profile}}); err != nil {
		t.Fatal(err)
	}
	if err := s.ConnectProfile(context.Background(), profile.ID); err != nil {
		t.Fatal(err)
	}
	// Routing registration need not open another host to exercise actual adapter
	// reconciliation; the local host supplies a valid stable peer identifier.
	node := s.CurrentNode()
	if err := node.RoutingTable.RegisterPeer(node.Host.ID(), "10.200.0.1", []string{"10.100.1.0/24", "0.0.0.0/0"}, node.Tun); err != nil {
		t.Fatal(err)
	}
	return s, observer, profile
}

func TestRuntimeDispatcherCorrelationAndSessionPolicy(t *testing.T) {
	s, observer, profile := runtimeNodeFixture(t)
	path, err := s.getProfilesFilePath()
	if err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	base := runtimeRequest{Version: 1, RequestID: "discovery", Operation: "status"}
	response := dispatchRuntime(t, s, base)
	if !response.Success || response.SessionID != "session-one" {
		t.Fatalf("discovery: %+v", response)
	}
	var status map[string]any
	if err := json.Unmarshal(response.Result, &status); err != nil {
		t.Fatal(err)
	}
	if status["connected"] != true || status["profile_revision"] != "revision-one" || status["active_profile_id"] != profile.ID {
		t.Fatalf("incomplete status: %v", status)
	}
	for _, test := range []struct{ operation, session, code string }{
		{"status", "obsolete", "stale_session"},
		{"routes.select", "", "stale_session"},
		{"logs.read", "", "stale_session"},
		{"native.state", "session-one", "unknown_operation"},
	} {
		request := base
		request.Operation, request.SessionID = test.operation, test.session
		reply := dispatchRuntime(t, s, request)
		if reply.Success || reply.Error == nil || reply.Error.Code != test.code || reply.SessionID != test.session {
			t.Fatalf("%+v: %+v", test, reply)
		}
	}
	badVersion := base
	badVersion.Version = 99
	if reply := dispatchRuntime(t, s, badVersion); reply.Error == nil || reply.Error.Code != "unsupported_version" {
		t.Fatalf("version reply: %+v", reply)
	}
	for _, malformed := range []string{
		`{"version":1,"request_id":"bad","operation":"status","session_id":"session-one","extra":true}`,
		`{"version":1,"request_id":"bad","operation":"status","session_id":"session-one"} {}`,
		`{"version":1,"request_id":"bad","operation":"status","session_id":"session-one",`,
	} {
		message, err := s.HandleRuntimeMessage(malformed)
		if err != nil {
			t.Fatal(err)
		}
		var reply runtimeResponse
		if err := json.Unmarshal([]byte(message), &reply); err != nil || reply.Success || reply.Error == nil {
			t.Fatalf("malformed reply %s: %v", message, err)
		}
		if reply.RequestID != "bad" || reply.Version != 1 || reply.SessionID != "session-one" {
			t.Fatalf("lost malformed-message correlation: %+v", reply)
		}
	}
	ignored, accept := []string{"10.100.1.25/24"}, true
	request := runtimeRequest{Version: 1, RequestID: "route", SessionID: "session-one", Operation: "routes.select", ProfileID: profile.ID, IgnoredSubnets: &ignored, AcceptExitNode: &accept}
	request.ProfileID = "wrong"
	if reply := dispatchRuntime(t, s, request); reply.Error == nil || reply.Error.Code != "stale_profile" {
		t.Fatalf("wrong profile: %+v", reply)
	}
	request.ProfileID = profile.ID
	if reply := dispatchRuntime(t, s, request); !reply.Success {
		t.Fatalf("route mutation: %+v", reply)
	}
	if !observer.installed("0.0.0.0/0") || observer.installed("10.100.1.0/24") {
		t.Fatal("runtime route selection did not reconcile adapters")
	}
	status, err = s.Status()
	if err != nil || status["accept_exit_node"] != true || !reflect.DeepEqual(status["ignored_subnets"], []string{"10.100.1.0/24"}) {
		t.Fatalf("runtime metadata: %v %v", status, err)
	}
	after, err := os.ReadFile(path)
	if err != nil || string(before) != string(after) {
		t.Fatalf("provider modified profiles.json: %v", err)
	}
}

func TestDelegateOfflineCRUDAndNativeLifecycle(t *testing.T) {
	s := profileTestServer(t)
	state := "disconnected"
	calls := 0
	client := delegateClientFunc(func(ctx context.Context, message string) (string, error) {
		var request runtimeRequest
		if err := json.Unmarshal([]byte(message), &request); err != nil {
			return "", err
		}
		calls++
		if request.Operation != "native.state" {
			return "", fmt.Errorf("offline request reached provider: %s", request.Operation)
		}
		if _, ok := ctx.Deadline(); !ok {
			t.Error("IPC missing deadline")
		}
		return runtimeTestReply(request, map[string]string{"state": state}), nil
	})
	if err := s.SetRuntimeClient(client); err != nil {
		t.Fatal(err)
	}
	p := lifecycleProfile()
	requireProfileStatus(t, profileRequest(t, s, http.MethodPost, "/api/profiles", p), http.StatusOK)
	requireProfileStatus(t, profileRequest(t, s, http.MethodPost, "/api/profiles/active", map[string]string{"profile_id": p.ID}), http.StatusOK)
	for _, nativeState := range []string{"disconnected", "connecting", "disconnecting"} {
		state = nativeState
		status, err := s.Status()
		if err != nil || status["connected"] != false || status["native_state"] != state || status["active_profile_id"] != p.ID {
			t.Fatalf("offline status: %v %v", status, err)
		}
	}
	requireProfileStatus(t, profileRequest(t, s, http.MethodPost, "/api/connect", map[string]string{"profile_id": p.ID}), http.StatusConflict)
	requireProfileStatus(t, profileRequest(t, s, http.MethodPost, "/api/disconnect", nil), http.StatusConflict)
	if err := s.StartNode(context.Background(), p, configForProfile(p)); !errors.Is(err, errNativeLifecycle) {
		t.Fatalf("delegate created node: %v", err)
	}
	if err := s.ConnectProfile(context.Background(), p.ID); !errors.Is(err, errNativeLifecycle) {
		t.Fatalf("delegate connected locally: %v", err)
	}
	if err := s.Disconnect(); !errors.Is(err, errNativeLifecycle) {
		t.Fatalf("delegate disconnected locally: %v", err)
	}
	if s.CurrentNode() != nil {
		t.Fatal("management server owns a node")
	}
	if err := s.SetRuntimeClient(client); err == nil {
		t.Fatal("runtime client changed after use")
	}
	state = "disconnected"
	policy := map[string]any{"profile_id": p.ID, "ignored_subnets": []string{"10.1.2.0/24"}, "accept_exit_node": true}
	requireProfileStatus(t, profileRequest(t, s, http.MethodPost, "/api/routes/select", policy), http.StatusOK)
	saved, err := s.Profile(p.ID)
	if err != nil || !saved.AcceptExitNode {
		t.Fatalf("offline route persistence: %+v %v", saved, err)
	}
	requireProfileStatus(t, profileRequest(t, s, http.MethodDelete, "/api/profiles?id="+p.ID, nil), http.StatusOK)
	prior := calls
	if err := s.Stop(); err != nil {
		t.Fatal(err)
	}
	if calls != prior {
		t.Fatal("stopping management server invoked provider lifecycle")
	}
}

func TestDelegateUnavailableAndCancellation(t *testing.T) {
	s := profileTestServer(t)
	mode := "unavailable"
	if err := s.SetRuntimeClient(delegateClientFunc(func(ctx context.Context, message string) (string, error) {
		var request runtimeRequest
		if err := json.Unmarshal([]byte(message), &request); err != nil {
			return "", err
		}
		if request.Operation == "native.state" {
			return runtimeTestReply(request, map[string]string{"state": "connected"}), nil
		}
		if mode == "cancel" {
			<-ctx.Done()
			return "", ctx.Err()
		}
		if mode == "correlation" {
			request.RequestID = "wrong"
			return runtimeTestReply(request, map[string]bool{"connected": true}), nil
		}
		return "", errors.New("provider went away")
	})); err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"unavailable", "correlation"} {
		mode = value
		requireProfileStatus(t, profileRequest(t, s, http.MethodGet, "/api/status", nil), http.StatusServiceUnavailable)
	}
	mode = "cancel"
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/status", nil).WithContext(ctx)
	done := make(chan struct{})
	go func() { s.Handler().ServeHTTP(w, r); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("cancelled IPC did not return")
	}
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("cancelled IPC status: %d", w.Code)
	}
}

func TestDelegateLiveRoutesAndPersistenceRollback(t *testing.T) {
	runtime, observer, p := runtimeNodeFixture(t)
	management := profileTestServer(t)
	if err := management.saveProfiles(ProfileList{Profiles: []Profile{p, {ID: "inactive", Mode: "endpoint"}}}); err != nil {
		t.Fatal(err)
	}
	routeCalls := 0
	var afterRoute func(int) error
	if err := management.SetRuntimeClient(delegateClientFunc(func(ctx context.Context, message string) (string, error) {
		var request runtimeRequest
		if err := json.Unmarshal([]byte(message), &request); err != nil {
			return "", err
		}
		if request.Operation == "native.state" {
			return runtimeTestReply(request, map[string]string{"state": "connected"}), nil
		}
		response, err := runtime.HandleRuntimeMessage(message)
		if request.Operation == "routes.select" {
			routeCalls++
			if afterRoute != nil {
				if err := afterRoute(routeCalls); err != nil {
					return "", err
				}
			}
		}
		return response, err
	})); err != nil {
		t.Fatal(err)
	}
	policy := map[string]any{"profile_id": p.ID, "ignored_subnets": []string{}, "accept_exit_node": true}
	observer.mu.Lock()
	observer.failAdd = "0.0.0.0/0"
	observer.mu.Unlock()
	requireProfileStatus(t, profileRequest(t, management, http.MethodPost, "/api/routes/select", policy), http.StatusInternalServerError)
	if routeCalls != 1 || observer.installed("0.0.0.0/0") {
		t.Fatal("failed runtime mutation retried or installed route")
	}
	observer.mu.Lock()
	observer.failAdd = ""
	observer.mu.Unlock()
	path, err := management.getProfilesFilePath()
	if err != nil {
		t.Fatal(err)
	}
	backup := path + ".saved"
	afterRoute = func(call int) error {
		if call != 2 {
			return nil
		}
		if err := os.Rename(path, backup); err != nil {
			return err
		}
		return os.Mkdir(path, 0700)
	}
	requireProfileStatus(t, profileRequest(t, management, http.MethodPost, "/api/routes/select", policy), http.StatusInternalServerError)
	if routeCalls != 3 || observer.installed("0.0.0.0/0") || !observer.installed("10.100.1.0/24") {
		t.Fatalf("remote rollback failed, calls=%d", routeCalls)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(backup, path); err != nil {
		t.Fatal(err)
	}
	afterRoute = nil
	requireProfileStatus(t, profileRequest(t, management, http.MethodPost, "/api/routes/select", policy), http.StatusOK)
	if !observer.installed("0.0.0.0/0") {
		t.Fatal("successful remote update did not install route")
	}
	saved, err := management.Profile(p.ID)
	if err != nil || !saved.AcceptExitNode {
		t.Fatalf("successful policy not persisted: %v", err)
	}
	requireProfileStatus(t, profileRequest(t, management, http.MethodDelete, "/api/profiles?id="+p.ID, nil), http.StatusConflict)
	prior := routeCalls
	policy["profile_id"] = "inactive"
	policy["accept_exit_node"] = false
	requireProfileStatus(t, profileRequest(t, management, http.MethodPost, "/api/routes/select", policy), http.StatusOK)
	if routeCalls != prior || !observer.installed("0.0.0.0/0") {
		t.Fatal("inactive profile modified running runtime")
	}
	// Simulate a provider generation changing after commit but before a failed
	// local save. Compensating rollback must retain the OLD session, never
	// rediscover and mutate the replacement generation.
	nextCall := routeCalls + 1
	afterRoute = func(call int) error {
		if call != nextCall {
			return nil
		}
		if err := os.Rename(path, backup); err != nil {
			return err
		}
		if err := os.Mkdir(path, 0700); err != nil {
			return err
		}
		runtime.runtimeMu.Lock()
		runtime.runtimeSession = "replacement-session"
		runtime.runtimeMu.Unlock()
		return nil
	}
	policy["profile_id"], policy["accept_exit_node"] = p.ID, false
	reply := profileRequest(t, management, http.MethodPost, "/api/routes/select", policy)
	requireProfileStatus(t, reply, http.StatusServiceUnavailable)
	if !strings.Contains(reply.Body.String(), "restore runtime route policy") || !strings.Contains(reply.Body.String(), "stale_session") {
		t.Fatalf("missing joined persistence/rollback failure: %s", reply.Body.String())
	}
	if routeCalls != nextCall+1 || observer.installed("0.0.0.0/0") {
		t.Fatal("rollback mutated replacement runtime or retried")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(backup, path); err != nil {
		t.Fatal(err)
	}
}

func TestRuntimeLogRingAndDelegateSessionCursorReset(t *testing.T) {
	b := &LogBroker{subscribers: make(map[chan string]bool), maxHistory: 500}
	for i := 1; i <= 700; i++ {
		b.Write([]byte(fmt.Sprint(i)))
	}
	batch := b.readEntries(0, 1000)
	if len(batch.Entries) != 500 || !batch.Truncated || batch.Entries[0].Sequence != 201 || batch.NextSequence != 700 {
		t.Fatalf("bounded history: %+v", batch)
	}
	batch = b.readEntries(650, 10)
	if len(batch.Entries) != 10 || batch.NextSequence != 660 || batch.Truncated {
		t.Fatalf("cursor batch: %+v", batch)
	}
	s := profileTestServer(t)
	session, expectedCursor := "first", uint64(0)
	if err := s.SetRuntimeClient(delegateClientFunc(func(ctx context.Context, message string) (string, error) {
		var req runtimeRequest
		if err := json.Unmarshal([]byte(message), &req); err != nil {
			return "", err
		}
		switch req.Operation {
		case "native.state":
			return runtimeTestReply(req, map[string]string{"state": "connected"}), nil
		case "status":
			req.SessionID = session
			return runtimeTestReply(req, map[string]any{"connected": true, "session_id": session, "profile_revision": "rev"}), nil
		case "logs.read":
			if req.SessionID != session || req.AfterSequence == nil || *req.AfterSequence != expectedCursor || req.Limit == nil || *req.Limit != 500 {
				return "", fmt.Errorf("wrong log cursor/session: %+v", req)
			}
			return runtimeTestReply(req, runtimeLogBatch{Entries: []LogEntry{{Sequence: expectedCursor + 1, Line: session}}, NextSequence: expectedCursor + 1}), nil
		default:
			return "", fmt.Errorf("unexpected operation %s", req.Operation)
		}
	})); err != nil {
		t.Fatal(err)
	}
	current, first, err := s.readDelegatedLogs(context.Background(), "", 0)
	if err != nil || current != "first" || first.NextSequence != 1 {
		t.Fatalf("first batch: %s %+v %v", current, first, err)
	}
	expectedCursor = 1
	current, second, err := s.readDelegatedLogs(context.Background(), current, first.NextSequence)
	if err != nil || second.NextSequence != 2 {
		t.Fatalf("continued cursor: %+v %v", second, err)
	}
	session, expectedCursor = "second", 0
	current, reset, err := s.readDelegatedLogs(context.Background(), current, second.NextSequence)
	if err != nil || current != "second" || reset.NextSequence != 1 || reset.Entries[0].Line != "second" {
		t.Fatalf("reset cursor: %s %+v %v", current, reset, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	request := httptest.NewRequest(http.MethodGet, "/api/logs", strings.NewReader("")).WithContext(ctx)
	w := httptest.NewRecorder()
	done := make(chan struct{})
	go func() { s.Handler().ServeHTTP(w, request); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("delegated SSE ignored cancellation")
	}
}

func TestRuntimeLogsProtocolBoundedHistory(t *testing.T) {
	s := profileTestServer(t)
	oldBroker, oldWriter := broker, log.Writer()
	broker = &LogBroker{subscribers: make(map[chan string]bool), maxHistory: 500}
	t.Cleanup(func() { broker = oldBroker; log.SetOutput(oldWriter) })
	if err := s.SetRuntimeSession("logs-session", "logs-revision"); err != nil {
		t.Fatal(err)
	}
	for i := range 700 {
		broker.Write([]byte(fmt.Sprintf("entry-%d", i)))
	}
	after, limit := uint64(0), 10000
	request := runtimeRequest{Version: 1, RequestID: "read", Operation: "logs.read", SessionID: "logs-session", AfterSequence: &after, Limit: &limit}
	response := dispatchRuntime(t, s, request)
	if !response.Success {
		t.Fatalf("logs reply: %+v", response)
	}
	var batch runtimeLogBatch
	if err := json.Unmarshal(response.Result, &batch); err != nil {
		t.Fatal(err)
	}
	if len(batch.Entries) != 500 || !batch.Truncated || batch.NextSequence != 700 || batch.Entries[0].Sequence != 201 {
		t.Fatalf("wrong bounded log response: %+v", batch)
	}
	after, limit = batch.NextSequence, 50
	response = dispatchRuntime(t, s, request)
	if err := json.Unmarshal(response.Result, &batch); err != nil {
		t.Fatal(err)
	}
	if len(batch.Entries) != 0 || batch.NextSequence != 700 || batch.Truncated {
		t.Fatalf("cursor replayed logs: %+v", batch)
	}
	request.AfterSequence = nil
	if response := dispatchRuntime(t, s, request); response.Error == nil || response.Error.Code != "invalid_request" {
		t.Fatalf("missing cursor accepted: %+v", response)
	}
}

func TestDelegateSSEStopCancelsIPC(t *testing.T) {
	s := profileTestServer(t)
	started := make(chan struct{})
	cancelled := make(chan struct{})
	if err := s.SetRuntimeClient(delegateClientFunc(func(ctx context.Context, message string) (string, error) {
		close(started)
		<-ctx.Done()
		close(cancelled)
		return "", ctx.Err()
	})); err != nil {
		t.Fatal(err)
	}
	finished := make(chan struct{})
	go func() {
		s.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/api/logs", nil))
		close(finished)
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("log IPC did not start")
	}
	stopped := make(chan error, 1)
	go func() { stopped <- s.Stop() }()
	select {
	case err := <-stopped:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("Stop blocked on delegated SSE")
	}
	select {
	case <-cancelled:
	case <-time.After(time.Second):
		t.Fatal("server cancellation did not reach provider IPC")
	}
	select {
	case <-finished:
	case <-time.After(time.Second):
		t.Fatal("SSE worker survived Stop")
	}
}
