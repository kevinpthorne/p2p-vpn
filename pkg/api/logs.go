package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

func (s *Server) handleSSELogs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "Streaming unsupported", http.StatusInternalServerError)
		return
	}
	s.mu.Lock()
	if s.stopped {
		s.mu.Unlock()
		http.Error(w, "API server is stopped", http.StatusServiceUnavailable)
		return
	}
	s.streamWorkers.Add(1)
	serverDone := s.serverContext.Done()
	defer s.streamWorkers.Done()
	s.mu.Unlock()
	if s.delegated() {
		ctx, cancel := context.WithCancel(r.Context())
		defer cancel()
		go func() {
			select {
			case <-serverDone:
				cancel()
			case <-ctx.Done():
			}
		}()
		s.serveDelegatedLogs(ctx, w, flusher)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	ch := broker.Subscribe()
	defer broker.Unsubscribe(ch)
	// Flush even with empty history so clients can observe stream establishment.
	flusher.Flush()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-serverDone:
			return
		case line, open := <-ch:
			if !open {
				return
			}
			line = strings.ReplaceAll(line, "\n", "\ndata: ")
			if _, err := fmt.Fprintf(w, "data: %s\n\n", line); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}

// readDelegatedLogs discovers each provider generation before fetching its
// bounded log batch. A new session always starts at cursor zero.
func (s *Server) readDelegatedLogs(ctx context.Context, session string, cursor uint64) (string, runtimeLogBatch, error) {
	status, err := s.delegatedStatus(ctx)
	if err != nil {
		return session, runtimeLogBatch{}, err
	}
	connected, _ := status["connected"].(bool)
	if !connected {
		return "", runtimeLogBatch{Entries: []LogEntry{}}, nil
	}
	current, _ := status["session_id"].(string)
	if current != session {
		cursor = 0
	}
	limit := 500
	response, err := s.requestRuntime(ctx, runtimeRequest{Operation: "logs.read", SessionID: current, AfterSequence: &cursor, Limit: &limit})
	if err != nil {
		return session, runtimeLogBatch{}, err
	}
	var batch runtimeLogBatch
	if err := json.Unmarshal(response.Result, &batch); err != nil {
		return session, batch, fmt.Errorf("%w: invalid log batch", errRuntimeUnavailable)
	}
	if len(batch.Entries) > 500 || batch.NextSequence < cursor {
		return session, batch, fmt.Errorf("%w: invalid log cursor", errRuntimeUnavailable)
	}
	last := cursor
	for _, entry := range batch.Entries {
		if entry.Sequence <= last {
			return session, batch, fmt.Errorf("%w: nonmonotonic log sequence", errRuntimeUnavailable)
		}
		last = entry.Sequence
	}
	if batch.NextSequence != last {
		return session, batch, fmt.Errorf("%w: inconsistent log cursor", errRuntimeUnavailable)
	}
	return current, batch, nil
}

func (s *Server) serveDelegatedLogs(ctx context.Context, w http.ResponseWriter, flusher http.Flusher) {
	session, batch, err := s.readDelegatedLogs(ctx, "", 0)
	if err != nil {
		code := http.StatusInternalServerError
		if errors.Is(err, errRuntimeUnavailable) {
			code = http.StatusServiceUnavailable
		}
		http.Error(w, err.Error(), code)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	flusher.Flush()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		for _, entry := range batch.Entries {
			line := strings.ReplaceAll(entry.Line, "\n", "\ndata: ")
			if _, err := fmt.Fprintf(w, "data: %s\n\n", line); err != nil {
				return
			}
		}
		flusher.Flush()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		session, batch, err = s.readDelegatedLogs(ctx, session, batch.NextSequence)
		if err != nil {
			return
		}
	}
}
