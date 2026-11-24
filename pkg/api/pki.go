package api

import (
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"

	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"github.com/kevinpthorne/p2p-vpn/pkg/pki"
	"github.com/libp2p/go-libp2p/core/peer"
)

func (s *Server) handlePKIGenerateCA(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		OutputDir string `json:"output_dir"`
	}
	if err := decodeProfileJSON(r, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.transitionMu.Lock()
	defer s.transitionMu.Unlock()
	pubPath, err := s.resolveKeyPath(filepath.Join(req.OutputDir, "ca.pub"), "")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	privPath, err := s.resolveKeyPath(filepath.Join(req.OutputDir, "ca.key"), "")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	pk, sk, err := pki.GenerateCAKeys()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if err := atomicPrivateWrite(privPath, pem.EncodeToMemory(&pem.Block{Type: "ML-DSA-87 PRIVATE KEY", Bytes: sk.Bytes()})); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if err := atomicPrivateWrite(pubPath, pem.EncodeToMemory(&pem.Block{Type: "ML-DSA-87 PUBLIC KEY", Bytes: pk.Bytes()})); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"ca_pub_path": pubPath, "ca_key_path": privPath})
}

func (s *Server) handlePKISign(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		CAPrivPath string `json:"ca_priv_path"`
		PeerID     string `json:"peer_id"`
		VirtualIP  string `json:"virtual_ip"`
	}
	if err := decodeProfileJSON(r, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	target, err := peer.Decode(req.PeerID)
	if err != nil {
		http.Error(w, fmt.Sprintf("invalid target peer ID: %v", err), http.StatusBadRequest)
		return
	}
	s.transitionMu.Lock()
	defer s.transitionMu.Unlock()
	path := req.CAPrivPath
	if path == "" {
		path = "ca.key"
	}
	content, err := s.readKeyFile(path)
	if err != nil {
		http.Error(w, fmt.Sprintf("read CA private key: %v", err), http.StatusInternalServerError)
		return
	}
	block, _ := pem.Decode(content)
	var raw []byte
	if block != nil {
		if block.Type != "ML-DSA-87 PRIVATE KEY" {
			http.Error(w, "invalid CA private key PEM type", http.StatusBadRequest)
			return
		}
		raw = block.Bytes
	} else if decoded, err := hex.DecodeString(strings.TrimSpace(string(content))); err == nil {
		raw = decoded
	} else {
		raw = content
	}
	sk := new(mldsa87.PrivateKey)
	if err := sk.UnmarshalBinary(raw); err != nil {
		http.Error(w, fmt.Sprintf("invalid CA private key: %v", err), http.StatusBadRequest)
		return
	}
	signature, err := pki.GenerateDualSignatures(sk, target, req.VirtualIP)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"signature": string(signature)})
}
