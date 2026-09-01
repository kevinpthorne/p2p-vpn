package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

func writeSignatureFile(identityPath, sigPEM string) (string, error) {
	pid, err := getPeerIDFromKey(identityPath)
	if err != nil {
		return "", err
	}

	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(home, ".config", "p2p-vpn", "signatures")
	if err := os.MkdirAll(dir, 0755); err != nil {
		return "", err
	}

	filePath := filepath.Join(dir, fmt.Sprintf("%s.sig", pid))
	err = os.WriteFile(filePath, []byte(strings.TrimSpace(sigPEM)), 0644)
	if err != nil {
		return "", err
	}
	return filePath, nil
}

func handleSignatureInstall(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		IdentityPath string `json:"identity_path"`
		Signature    string `json:"signature"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	path, err := writeSignatureFile(req.IdentityPath, req.Signature)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"sig_path": path})
}
