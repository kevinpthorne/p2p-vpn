package api

import (
	"crypto/rand"
	"encoding/json"
	"net/http"
	"os"

	"github.com/kevinpthorne/p2p-vpn/pkg/identity"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
)

// getPeerIDFromKey never generates a missing key or substitutes hardware keys.
func getPeerIDFromKey(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	key, err := crypto.UnmarshalPrivateKey(data)
	if err != nil {
		return "", err
	}
	if err := os.Chmod(path, 0600); err != nil {
		return "", err
	}
	pid, err := peer.IDFromPrivateKey(key)
	if err != nil {
		return "", err
	}
	return pid.String(), nil
}

func (s *Server) handleIdentityInfo(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Path string `json:"path"`
	}
	if err := decodeProfileJSON(r, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.transitionMu.Lock()
	defer s.transitionMu.Unlock()
	path, err := s.resolveKeyPath(req.Path, "identity-endpoint.key")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	pid, err := getPeerIDFromKey(path)
	if err != nil && !os.IsNotExist(err) {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"peer_id": pid, "path": path})
}

func (s *Server) handleIdentityGenerate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Path string `json:"path"`
	}
	if err := decodeProfileJSON(r, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.transitionMu.Lock()
	defer s.transitionMu.Unlock()
	path, err := s.resolveKeyPath(req.Path, "identity-endpoint.key")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	key, _, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	pid, err := peer.IDFromPrivateKey(key)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	// SaveIdentity writes a private temporary file before atomically replacing
	// the old key, so a failed regeneration cannot destroy the previous identity.
	if err := identity.NewFileProvider(path).SaveIdentity(key); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"peer_id": pid.String(), "path": path})
}
