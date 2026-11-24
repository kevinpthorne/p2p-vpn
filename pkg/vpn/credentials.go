package vpn

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"

	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"github.com/kevinpthorne/p2p-vpn/pkg/identity"
	"github.com/kevinpthorne/p2p-vpn/pkg/pki"
	"github.com/libp2p/go-libp2p/core/crypto"
)

// prepareNodeCredentials resolves identity before deriving any signature artifact
// names. API/mobile callers supply an inline file identity to bypass hardware
// providers; CLI callers retain hardware-first identity acquisition.
func prepareNodeCredentials(cfg *NodeConfig) (crypto.PrivKey, []byte, error) {
	identityPath, err := cfg.resolveKeyPath(cfg.IdentityPath, fmt.Sprintf("identity-%s.key", cfg.Mode))
	if err != nil {
		return nil, nil, fmt.Errorf("resolve identity: %w", err)
	}
	cfg.IdentityPath = identityPath
	var priv crypto.PrivKey
	if cfg.IdentityKeyContent != "" {
		encoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(cfg.IdentityKeyContent))
		if err != nil {
			return nil, nil, fmt.Errorf("decode inline identity base64: %w", err)
		}
		priv, err = crypto.UnmarshalPrivateKey(encoded)
		if err != nil {
			return nil, nil, fmt.Errorf("decode inline identity: %w", err)
		}
		if err := identity.NewFileProvider(identityPath).SaveIdentity(priv); err != nil {
			return nil, nil, fmt.Errorf("save inline identity: %w", err)
		}
	} else {
		priv, err = GetIdentity(identityPath)
		if err != nil {
			return nil, nil, fmt.Errorf("manage identity: %w", err)
		}
	}

	var dataKey []byte
	if cfg.Mode == "endpoint" {
		if cfg.TunIP == "" {
			return nil, nil, fmt.Errorf("endpoint mode requires a virtual TUN IP/CIDR")
		}
		ip, _, err := net.ParseCIDR(cfg.TunIP)
		if err != nil || ip.To4() == nil {
			return nil, nil, fmt.Errorf("endpoint TUN address must be an IPv4 CIDR: %q", cfg.TunIP)
		}
		dataKey, err = prepareDataKey(cfg)
		if err != nil {
			return nil, nil, err
		}
	}

	var ca *mldsa87.PublicKey
	if cfg.CaKeyContent != "" {
		ca, err = pki.ParsePublicKeyPEM([]byte(cfg.CaKeyContent))
	} else if cfg.CaKeyPath != "" {
		cfg.CaKeyPath, err = cfg.resolveLocalKeyPath(cfg.CaKeyPath)
		if err == nil {
			ca, err = pki.ReadPublicKeyBytes(cfg.CaKeyPath)
		}
	}
	if err != nil {
		return nil, nil, fmt.Errorf("load CA public key: %w", err)
	}

	var signature []byte
	if cfg.NodeSigContent != "" {
		inline := []byte(cfg.NodeSigContent)
		if validationErr := pki.ValidateNodeSignature(inline); validationErr == nil {
			signature = inline
			path, err := cfg.resolveKeyPath(filepath.Base(identityPath)+"-sig.pem", "")
			if err != nil {
				return nil, nil, fmt.Errorf("resolve signature: %w", err)
			}
			if err := writePrivateCredential(path, signature); err != nil {
				return nil, nil, fmt.Errorf("save signature: %w", err)
			}
		} else {
			path, err := cfg.resolveLocalKeyPath(cfg.NodeSigContent)
			if err != nil {
				return nil, nil, fmt.Errorf("resolve node signature: %w", err)
			}
			signature, err = os.ReadFile(path)
			if err != nil {
				return nil, nil, fmt.Errorf("read node signature: %w", err)
			}
			if err := pki.ValidateNodeSignature(signature); err != nil {
				return nil, nil, fmt.Errorf("validate node signature: %w", err)
			}
		}
	}

	if len(dataKey) != 0 {
		if err := InitCipher(dataKey); err != nil {
			return nil, nil, fmt.Errorf("initialize data cipher: %w", err)
		}
		log.Println("🔒 AES-256-GCM End-to-End Encryption ENABLED")
	}
	pki.CAPubKey = ca
	// Keep every PEM block: handshakes choose the base or routing signature.
	pki.NodeSignature = signature
	if ca != nil {
		log.Println("🛡️ PKI Authentication ENABLED using CA Public Key")
		if len(signature) == 0 {
			log.Println("⚠️ WARNING: CA public key is set without a node signature; CA-enforcing peers cannot authenticate this node.")
		}
	}
	return priv, dataKey, nil
}

func prepareDataKey(cfg *NodeConfig) ([]byte, error) {
	var content []byte
	var key []byte
	var err error
	inline := false
	if cfg.DataKeyContent != "" {
		// Preserve existing local filename inputs, including hexadecimal names.
		if _, statErr := os.Stat(cfg.DataKeyContent); statErr == nil {
			content, err = os.ReadFile(cfg.DataKeyContent)
			if err != nil {
				return nil, fmt.Errorf("read data key: %w", err)
			}
		} else if !os.IsNotExist(statErr) {
			return nil, fmt.Errorf("inspect data key: %w", statErr)
		} else {
			key, err = hex.DecodeString(strings.TrimSpace(cfg.DataKeyContent))
			if err == nil {
				inline = true
			} else {
				path, err := cfg.resolveKeyPath(cfg.DataKeyContent, "")
				if err != nil {
					return nil, fmt.Errorf("resolve data key: %w", err)
				}
				content, err = os.ReadFile(path)
				if err != nil {
					return nil, fmt.Errorf("read data key: %w", err)
				}
			}
		}
	} else if cfg.DataKeyPath != "" {
		path, err := cfg.resolveLocalKeyPath(cfg.DataKeyPath)
		if err != nil {
			return nil, fmt.Errorf("resolve data key: %w", err)
		}
		content, err = os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read data key: %w", err)
		}
		cfg.DataKeyPath = path
	} else {
		return nil, fmt.Errorf("endpoint mode requires a data key")
	}
	if !inline {
		key, err = hex.AppendDecode(nil, bytes.TrimSpace(content))
		if err != nil {
			return nil, fmt.Errorf("invalid data key hex: %w", err)
		}
	}
	if len(key) != 32 {
		return nil, fmt.Errorf("data key must be 32 bytes (64 hex characters), got %d", len(key))
	}
	if inline {
		// Hash the logical cluster identifier so it can never introduce paths.
		cluster := sha256.Sum256([]byte(cfg.ClusterID))
		path, err := cfg.resolveKeyPath(fmt.Sprintf("%x-data.key", cluster), "")
		if err != nil {
			return nil, fmt.Errorf("resolve data key artifact: %w", err)
		}
		if err := writePrivateCredential(path, []byte(hex.EncodeToString(key))); err != nil {
			return nil, fmt.Errorf("save data key: %w", err)
		}
		cfg.DataKeyPath = path
	}
	return key, nil
}

// Existing local filenames retain their CLI meaning. Only a genuinely missing
// relative file falls back to sandbox keys; permission and other errors survive.
func (cfg *NodeConfig) resolveLocalKeyPath(path string) (string, error) {
	if _, err := os.Stat(path); err == nil {
		return path, nil
	} else if !os.IsNotExist(err) {
		return "", err
	}
	return cfg.resolveKeyPath(path, "")
}

func (cfg *NodeConfig) resolveKeyPath(path, defaultName string) (string, error) {
	return resolveKeyPathIn(cfg.DataDir, path, defaultName)
}

func writePrivateCredential(path string, content []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	if err := file.Chmod(0600); err != nil {
		file.Close()
		return err
	}
	if _, err := file.Write(content); err != nil {
		file.Close()
		return err
	}
	return file.Close()
}
