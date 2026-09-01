package api

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"github.com/libp2p/go-libp2p/core/peer"
)

func handlePKIGenerateCA(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		OutputDir string `json:"output_dir"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	log.Println("🔑 Generating ML-DSA-87 CA key pair via API...")
	pk, sk, err := mldsa87.GenerateKey(rand.Reader)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	pkPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "ML-DSA-87 PUBLIC KEY",
		Bytes: pk.Bytes(),
	})
	skPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "ML-DSA-87 PRIVATE KEY",
		Bytes: sk.Bytes(),
	})

	pubPath := filepath.Join(req.OutputDir, "ca.pub")
	privPath := filepath.Join(req.OutputDir, "ca.key")

	if err := os.WriteFile(pubPath, pkPEM, 0644); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if err := os.WriteFile(privPath, skPEM, 0600); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	log.Printf("✅ CA Keys successfully written to %s and %s!", pubPath, privPath)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{
		"ca_pub_path": pubPath,
		"ca_key_path": privPath,
	})
}

func handlePKISign(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		CAPrivPath string `json:"ca_priv_path"`
		PeerID     string `json:"peer_id"`
		VirtualIP  string `json:"virtual_ip"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	targetPeerID, err := peer.Decode(req.PeerID)
	if err != nil {
		http.Error(w, fmt.Sprintf("Invalid target Peer ID: %v", err), http.StatusBadRequest)
		return
	}

	skPEM, err := os.ReadFile(req.CAPrivPath)
	if err != nil {
		http.Error(w, fmt.Sprintf("Failed to read CA private key file: %v", err), http.StatusBadRequest)
		return
	}
	block, _ := pem.Decode(skPEM)
	var skBytes []byte
	if block == nil || block.Type != "ML-DSA-87 PRIVATE KEY" {
		str := strings.TrimSpace(string(skPEM))
		if hb, err := hex.DecodeString(str); err == nil {
			skBytes = hb
		} else {
			skBytes = skPEM
		}
	} else {
		skBytes = block.Bytes
	}

	sk := new(mldsa87.PrivateKey)
	if err := sk.UnmarshalBinary(skBytes); err != nil {
		http.Error(w, fmt.Sprintf("Invalid CA private key format: %v", err), http.StatusBadRequest)
		return
	}

	ctxBytes := []byte("p2p-vpn-auth")

	// 1. Generate Base Signature
	baseSigBytes := make([]byte, mldsa87.SignatureSize)
	if err = mldsa87.SignTo(sk, []byte(targetPeerID.String()), ctxBytes, true, baseSigBytes); err != nil {
		http.Error(w, fmt.Sprintf("Failed to sign base Peer ID: %v", err), http.StatusInternalServerError)
		return
	}
	sigPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "ML-DSA-87 SIGNATURE",
		Bytes: baseSigBytes,
	})

	// 2. Generate Routing Signature if IP provided
	if req.VirtualIP != "" {
		routingMsg := []byte(fmt.Sprintf("%s|%s", targetPeerID.String(), req.VirtualIP))
		routingSigBytes := make([]byte, mldsa87.SignatureSize)
		if err = mldsa87.SignTo(sk, routingMsg, ctxBytes, true, routingSigBytes); err != nil {
			http.Error(w, fmt.Sprintf("Failed to sign routing info: %v", err), http.StatusInternalServerError)
			return
		}
		routingPEM := pem.EncodeToMemory(&pem.Block{
			Type:  "ML-DSA-87 ROUTING SIGNATURE",
			Bytes: routingSigBytes,
		})
		sigPEM = append(sigPEM, routingPEM...)
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{
		"signature": string(sigPEM),
	})
}
