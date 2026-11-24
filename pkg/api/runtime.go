package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"slices"
	"strings"
	"time"
)

// RuntimeClient is implemented by the management process's native provider IPC.
// Implementations must honor cancellation and must not retry mutations.
type RuntimeClient interface {
	Request(ctx context.Context, message string) (string, error)
}

var errNativeLifecycle = errors.New("use native VPN lifecycle to connect or disconnect")
var errRuntimeUnavailable = errors.New("native VPN runtime unavailable")

// SetRuntimeClient delegates runtime ownership before any server use.
func (s *Server) SetRuntimeClient(client RuntimeClient) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.runtimeMu.Lock()
	defer s.runtimeMu.Unlock()
	if s.initialized || s.runtimeSession != "" {
		return errors.New("runtime client must be registered before server use")
	}
	if client == nil {
		return errors.New("runtime client is required")
	}
	s.runtimeClient = client
	return nil
}

func (s *Server) delegated() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.runtimeClient != nil
}

// SetRuntimeSession pins the provider session before startup and captures logs
// without requiring an HTTP listener in the extension process.
func (s *Server) SetRuntimeSession(sessionID, revision string) error {
	if strings.TrimSpace(sessionID) == "" || strings.TrimSpace(revision) == "" {
		return errors.New("runtime session and profile revision are required")
	}
	s.transitionMu.Lock()
	defer s.transitionMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.runtimeClient != nil || s.ActiveNode != nil || s.initialized {
		return errors.New("runtime session must be set before server use")
	}
	s.runtimeMu.Lock()
	if s.runtimeSession != "" {
		s.runtimeMu.Unlock()
		return errors.New("runtime session is already pinned")
	}
	s.runtimeSession, s.runtimeRevision = sessionID, revision
	s.runtimeMu.Unlock()
	broker.mu.Lock()
	broker.history = broker.history[:0]
	broker.sequence = 0
	broker.mu.Unlock()
	log.SetOutput(io.MultiWriter(os.Stderr, broker))
	return nil
}

type runtimeRequest struct {
	Version        int       `json:"version"`
	RequestID      string    `json:"request_id"`
	Operation      string    `json:"operation"`
	SessionID      string    `json:"session_id"`
	ProfileID      string    `json:"profile_id,omitempty"`
	IgnoredSubnets *[]string `json:"ignored_subnets,omitempty"`
	AcceptExitNode *bool     `json:"accept_exit_node,omitempty"`
	AfterSequence  *uint64   `json:"after_sequence,omitempty"`
	Limit          *int      `json:"limit,omitempty"`
}

type runtimeError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (e *runtimeError) Error() string { return e.Code + ": " + e.Message }

type runtimeResponse struct {
	Version   int             `json:"version"`
	RequestID string          `json:"request_id"`
	SessionID string          `json:"session_id"`
	Success   bool            `json:"success"`
	Result    json.RawMessage `json:"result,omitempty"`
	Error     *runtimeError   `json:"error,omitempty"`
}

func decodeRuntimeJSON(message string, target any) error {
	decoder := json.NewDecoder(strings.NewReader(message))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return errors.New("expected one JSON object")
	}
	return nil
}

func runtimeCorrelation(message string) runtimeRequest {
	var request runtimeRequest
	decoder := json.NewDecoder(strings.NewReader(message))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return request
	}
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			break
		}
		key, ok := token.(string)
		if !ok {
			break
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			break
		}
		switch key {
		case "version":
			_ = json.Unmarshal(value, &request.Version)
		case "request_id":
			_ = json.Unmarshal(value, &request.RequestID)
		case "session_id":
			_ = json.Unmarshal(value, &request.SessionID)
		}
	}
	return request
}

// HandleRuntimeMessage is the provider-only protocol dispatcher. Route mutations
// update core/runtime metadata, never the management process's profiles.json.
func (s *Server) HandleRuntimeMessage(message string) (string, error) {
	req := runtimeCorrelation(message)
	reply := runtimeResponse{Version: req.Version, RequestID: req.RequestID, SessionID: req.SessionID}
	respond := func(result any, code string, err error) (string, error) {
		if err != nil {
			reply.Error = &runtimeError{Code: code, Message: err.Error()}
		} else {
			reply.Success = true
			data, marshalErr := json.Marshal(result)
			if marshalErr != nil {
				return "", marshalErr
			}
			reply.Result = data
		}
		data, err := json.Marshal(reply)
		return string(data), err
	}
	if err := decodeRuntimeJSON(message, &req); err != nil {
		return respond(nil, "invalid_request", err)
	}
	var fields map[string]json.RawMessage
	_ = json.Unmarshal([]byte(message), &fields)
	for _, name := range []string{"version", "request_id", "operation", "session_id"} {
		if value, ok := fields[name]; !ok || string(value) == "null" {
			return respond(nil, "invalid_request", fmt.Errorf("%s is required", name))
		}
	}
	if req.Version != 1 {
		return respond(nil, "unsupported_version", errors.New("protocol version 1 required"))
	}
	if req.RequestID == "" || req.Operation == "" {
		return respond(nil, "invalid_request", errors.New("request_id and operation are required"))
	}
	if s.delegated() {
		return respond(nil, "invalid_operation", errors.New("management server does not own a runtime"))
	}
	if req.Operation != "status" && req.Operation != "routes.select" && req.Operation != "logs.read" {
		return respond(nil, "unknown_operation", errors.New("unsupported runtime operation"))
	}
	// Serialize session checks and mutation with teardown, but status itself stays
	// lock-free with respect to transitions for native routing callbacks.
	s.transitionMu.Lock()
	defer s.transitionMu.Unlock()
	s.runtimeMu.Lock()
	session := s.runtimeSession
	s.runtimeMu.Unlock()
	if session == "" {
		return respond(nil, "unavailable", errRuntimeUnavailable)
	}
	if req.SessionID != session && !(req.Operation == "status" && req.SessionID == "") {
		return respond(nil, "stale_session", errors.New("runtime session does not match"))
	}
	if req.Operation == "status" && req.SessionID == "" {
		reply.SessionID = session
	}
	switch req.Operation {
	case "status":
		if req.ProfileID != "" || req.IgnoredSubnets != nil || req.AcceptExitNode != nil || req.AfterSequence != nil || req.Limit != nil {
			return respond(nil, "invalid_request", errors.New("unexpected status fields"))
		}
		status, err := s.localStatus()
		return respond(status, "operation_failed", err)
	case "routes.select":
		if req.ProfileID == "" || req.IgnoredSubnets == nil || req.AcceptExitNode == nil || req.AfterSequence != nil || req.Limit != nil {
			return respond(nil, "invalid_request", errors.New("profile_id, ignored_subnets and accept_exit_node are required"))
		}
		ignored, err := canonicalProfileCIDRs(*req.IgnoredSubnets)
		if err != nil {
			return respond(nil, "invalid_request", err)
		}
		s.mu.Lock()
		node := s.ActiveNode
		var profile Profile
		if s.ActiveProfile != nil {
			profile = cloneProfile(*s.ActiveProfile)
		}
		s.mu.Unlock()
		if node == nil {
			return respond(nil, "unavailable", errRuntimeUnavailable)
		}
		if profile.ID != req.ProfileID {
			return respond(nil, "stale_profile", errors.New("profile does not match running session"))
		}
		if err := node.ApplyRouteFilter(ignored, *req.AcceptExitNode); err != nil {
			return respond(nil, "operation_failed", err)
		}
		profile.IgnoredSubnets, profile.AcceptExitNode = ignored, *req.AcceptExitNode
		s.mu.Lock()
		s.ActiveProfile = &profile
		s.mu.Unlock()
		status, err := s.localStatus()
		return respond(status, "operation_failed", err)
	case "logs.read":
		if req.AfterSequence == nil || req.Limit == nil || *req.Limit <= 0 || req.ProfileID != "" || req.IgnoredSubnets != nil || req.AcceptExitNode != nil {
			return respond(nil, "invalid_request", errors.New("after_sequence and positive limit are required"))
		}
		return respond(broker.readEntries(*req.AfterSequence, *req.Limit), "", nil)
	}
	panic("unreachable runtime operation")
}

// LogEntry shares the broker's single bounded history with HTTP subscriptions.
type LogEntry struct {
	Sequence uint64 `json:"sequence"`
	Line     string `json:"line"`
}

type runtimeLogBatch struct {
	Entries      []LogEntry `json:"entries"`
	NextSequence uint64     `json:"next_sequence"`
	Truncated    bool       `json:"truncated"`
}

func (b *LogBroker) readEntries(after uint64, limit int) runtimeLogBatch {
	b.mu.Lock()
	defer b.mu.Unlock()
	if limit > 500 {
		limit = 500
	}
	batch := runtimeLogBatch{Entries: make([]LogEntry, 0), NextSequence: after}
	if len(b.history) != 0 {
		batch.Truncated = after < b.history[0].Sequence-1
	}
	for _, entry := range b.history {
		if entry.Sequence <= after {
			continue
		}
		if len(batch.Entries) == limit {
			break
		}
		batch.Entries = append(batch.Entries, entry)
		batch.NextSequence = entry.Sequence
	}
	return batch
}

func (s *Server) requestRuntime(ctx context.Context, req runtimeRequest) (runtimeResponse, error) {
	s.mu.Lock()
	client := s.runtimeClient
	serverContext := s.serverContext
	stopped := s.stopped
	s.mu.Unlock()
	if client == nil {
		return runtimeResponse{}, errRuntimeUnavailable
	}
	if stopped || serverContext.Err() != nil {
		return runtimeResponse{}, fmt.Errorf("%w: API server is stopped", errRuntimeUnavailable)
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	stop := context.AfterFunc(serverContext, cancel)
	defer stop()
	if err := ctx.Err(); err != nil {
		return runtimeResponse{}, fmt.Errorf("%w: %v", errRuntimeUnavailable, err)
	}
	req.Version, req.RequestID = 1, fmt.Sprint(s.runtimeRequestID.Add(1))
	data, err := json.Marshal(req)
	if err != nil {
		return runtimeResponse{}, err
	}
	type outcome struct {
		message string
		err     error
	}
	done := make(chan outcome, 1)
	go func() { message, err := client.Request(ctx, string(data)); done <- outcome{message, err} }()
	var result outcome
	select {
	case result = <-done:
	case <-ctx.Done():
		return runtimeResponse{}, fmt.Errorf("%w: %v", errRuntimeUnavailable, ctx.Err())
	}
	if result.err != nil {
		return runtimeResponse{}, fmt.Errorf("%w: %v", errRuntimeUnavailable, result.err)
	}
	var response runtimeResponse
	if err := decodeRuntimeJSON(result.message, &response); err != nil {
		return response, fmt.Errorf("%w: invalid reply: %v", errRuntimeUnavailable, err)
	}
	discovery := req.Operation == "status" && req.SessionID == ""
	if response.Version != 1 || response.RequestID != req.RequestID || (!discovery && response.SessionID != req.SessionID) {
		return response, fmt.Errorf("%w: mismatched reply correlation", errRuntimeUnavailable)
	}
	if !response.Success {
		if response.Error == nil {
			return response, fmt.Errorf("%w: missing runtime error", errRuntimeUnavailable)
		}
		if response.Error.Code == "unavailable" || response.Error.Code == "stale_session" {
			return response, fmt.Errorf("%w: %w", errRuntimeUnavailable, response.Error)
		}
		return response, response.Error
	}
	if response.Error != nil || len(response.Result) == 0 {
		return response, fmt.Errorf("%w: invalid successful reply", errRuntimeUnavailable)
	}
	return response, nil
}

func (s *Server) delegatedStatus(ctx context.Context) (map[string]interface{}, error) {
	response, err := s.requestRuntime(ctx, runtimeRequest{Operation: "native.state"})
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errRuntimeUnavailable, err)
	}
	var native struct {
		State string `json:"state"`
	}
	if err := json.Unmarshal(response.Result, &native); err != nil {
		return nil, fmt.Errorf("%w: invalid native state", errRuntimeUnavailable)
	}
	switch native.State {
	case "disconnected", "connecting", "disconnecting":
		s.runtimeMu.Lock()
		s.runtimeSession, s.runtimeRevision = "", ""
		s.runtimeMu.Unlock()
		status, err := s.localStatus()
		if err != nil {
			return nil, err
		}
		status["native_state"] = native.State
		return status, nil
	case "connected":
		// Discovery is deliberately fresh per request: a provider may restart while
		// Runner remains alive. Mutations use only this discovered exact session.
		response, err = s.requestRuntime(ctx, runtimeRequest{Operation: "status"})
		if err != nil {
			return nil, fmt.Errorf("%w: %v", errRuntimeUnavailable, err)
		}
		var status map[string]interface{}
		if err := json.Unmarshal(response.Result, &status); err != nil {
			return nil, fmt.Errorf("%w: invalid runtime status", errRuntimeUnavailable)
		}
		session, _ := status["session_id"].(string)
		revision, _ := status["profile_revision"].(string)
		connected, valid := status["connected"].(bool)
		if session == "" || session != response.SessionID || revision == "" || !valid || !connected {
			return nil, fmt.Errorf("%w: connected provider returned invalid status", errRuntimeUnavailable)
		}
		s.runtimeMu.Lock()
		s.runtimeSession, s.runtimeRevision = session, revision
		s.runtimeMu.Unlock()
		status["native_state"] = native.State
		return status, nil
	default:
		return nil, fmt.Errorf("%w: unknown native state %q", errRuntimeUnavailable, native.State)
	}
}

func statusPolicy(status map[string]interface{}) (string, []string, bool, error) {
	session, _ := status["session_id"].(string)
	accept, ok := status["accept_exit_node"].(bool)
	data, err := json.Marshal(status["ignored_subnets"])
	var ignored []string
	if err == nil {
		err = json.Unmarshal(data, &ignored)
	}
	if session == "" || !ok || err != nil || ignored == nil {
		return "", nil, false, fmt.Errorf("%w: invalid runtime policy", errRuntimeUnavailable)
	}
	return session, ignored, accept, nil
}

func (s *Server) remoteRouteSelection(ctx context.Context, session, profile string, ignored []string, accept bool) error {
	response, err := s.requestRuntime(ctx, runtimeRequest{Operation: "routes.select", SessionID: session, ProfileID: profile, IgnoredSubnets: &ignored, AcceptExitNode: &accept})
	if err != nil {
		return err
	}
	var status map[string]interface{}
	if err := json.Unmarshal(response.Result, &status); err != nil {
		return fmt.Errorf("%w: invalid route result", errRuntimeUnavailable)
	}
	actualSession, actualIgnored, actualAccept, err := statusPolicy(status)
	if err != nil {
		return err
	}
	if actualSession != session || status["active_profile_id"] != profile || status["connected"] != true || actualAccept != accept || !slices.Equal(actualIgnored, ignored) {
		return fmt.Errorf("%w: route result does not match requested policy", errRuntimeUnavailable)
	}
	return nil
}

// selectDelegatedRoutes runs under transitionMu, so the remote mutation and
// local persistence form one management transaction. Every IPC uses the exact
// discovered session; a restarted provider can never receive its rollback.
func (s *Server) selectDelegatedRoutes(ctx context.Context, list ProfileList, index int, ignored []string, accept bool) error {
	status, err := s.delegatedStatus(ctx)
	if err != nil {
		return err
	}
	connected, _ := status["connected"].(bool)
	profileID := list.Profiles[index].ID
	runningID, _ := status["active_profile_id"].(string)
	live := connected && runningID == profileID
	var session string
	var previousIgnored []string
	var previousAccept bool
	if live {
		session, previousIgnored, previousAccept, err = statusPolicy(status)
		if err != nil {
			return err
		}
		if err := s.remoteRouteSelection(ctx, session, profileID, ignored, accept); err != nil {
			return err
		}
	}
	list.Profiles[index].IgnoredSubnets = append([]string{}, ignored...)
	list.Profiles[index].AcceptExitNode = accept
	if err := s.saveProfiles(list); err != nil {
		if live {
			// Persistence rollback still has a bounded chance to run when the
			// original HTTP request was cancelled after the remote commit.
			rollbackCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			if restoreErr := s.remoteRouteSelection(rollbackCtx, session, profileID, previousIgnored, previousAccept); restoreErr != nil {
				err = errors.Join(err, fmt.Errorf("restore runtime route policy: %w", restoreErr))
			}
		}
		return err
	}
	return nil
}
