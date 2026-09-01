package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"

	"github.com/kevinpthorne/p2p-vpn/pkg/vpn"
	"github.com/libp2p/go-libp2p/core/peer"
)

func handleIdentityInfo(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		Path string `json:"path"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	if req.Path == "" {
		http.Error(w, "path is required", http.StatusBadRequest)
		return
	}

	pid, err := getPeerIDFromKey(req.Path)
	if err != nil {
		// Key might not exist, but don't error out, just return empty so UI knows
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"peer_id": ""})
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"peer_id": pid})
}

func getPeerIDFromKey(path string) (string, error) {
	if _, err := os.Stat(path); os.IsNotExist(err) {
		return "", errors.New("file does not exist")
	}
	privKey, err := vpn.GetIdentity(path)
	if err != nil {
		return "", err
	}
	pid, err := peer.IDFromPrivateKey(privKey)
	if err != nil {
		return "", err
	}
	return pid.String(), nil
}

func handleIdentityGenerate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		Path string `json:"path"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	if req.Path == "" {
		http.Error(w, "path is required", http.StatusBadRequest)
		return
	}

	// Remove old if any
	_ = os.Remove(req.Path)

	privKey, err := vpn.GetIdentity(req.Path)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	pid, err := peer.IDFromPrivateKey(privKey)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"peer_id": pid.String()})
}
