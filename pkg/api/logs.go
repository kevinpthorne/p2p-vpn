package api

import (
	"fmt"
	"net/http"
)

func handleSSELogs(w http.ResponseWriter, r *http.Request) {
	// Set header for Server-Sent Events (SSE)
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("Access-Control-Allow-Origin", "*")

	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "Streaming unsupported!", http.StatusInternalServerError)
		return
	}

	// Subscribe to broker
	ch := broker.Subscribe()
	defer broker.Unsubscribe(ch)

	// Watch client disconnect
	notify := r.Context().Done()

	for {
		select {
		case <-notify:
			return
		case line := <-ch:
			// Write in SSE format: data: <msg>\n\n
			fmt.Fprintf(w, "data: %s\n\n", line)
			flusher.Flush()
		}
	}
}
