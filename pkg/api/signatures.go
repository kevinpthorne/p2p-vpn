package api

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"strings"

	"github.com/kevinpthorne/p2p-vpn/pkg/pki"
)

func (s *Server) writeSignatureFile(identityPath, signature string) (string, error) {
	if err := pki.ValidateNodeSignature([]byte(signature)); err != nil {
		return "", err
	}
	identityPath, err := s.resolveKeyPath(identityPath, "identity-endpoint.key")
	if err != nil {
		return "", err
	}
	pid, err := getPeerIDFromKey(identityPath)
	if err != nil {
		return "", err
	}
	path, err := s.resolveDataPath(filepath.Join("signatures", pid+".sig"))
	if err != nil {
		return "", err
	}
	if err := atomicPrivateWrite(path, []byte(strings.TrimSpace(signature))); err != nil {
		return "", err
	}
	return path, nil
}

func (s *Server) handleSignatureInstall(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		IdentityPath string `json:"identity_path"`
		Signature    string `json:"signature"`
	}
	if err := decodeProfileJSON(r, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := pki.ValidateNodeSignature([]byte(req.Signature)); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.transitionMu.Lock()
	defer s.transitionMu.Unlock()
	path, err := s.writeSignatureFile(req.IdentityPath, req.Signature)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"sig_path": path})
}
