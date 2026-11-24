package vpn

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"github.com/kevinpthorne/p2p-vpn/pkg/pki"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
)

// These cases deliberately run serially: cipher, PKI and data-root state are
// process-wide, just as they are for the single production node.
func credentialSandbox(t *testing.T) string {
	t.Helper()
	dataDirectory.RLock()
	oldRoot := dataDirectory.path
	dataDirectory.RUnlock()
	oldCA, oldSignature := pki.CAPubKey, pki.NodeSignature
	oldCipher, oldSalt, oldSequence := dataAEAD, nonceSalt, nonceSeq
	t.Cleanup(func() {
		SetDataDir(oldRoot)
		pki.CAPubKey, pki.NodeSignature = oldCA, oldSignature
		dataAEAD, nonceSalt, nonceSeq = oldCipher, oldSalt, oldSequence
	})
	root := filepath.Join(t.TempDir(), "private", "vpn")
	SetDataDir(root)
	return root
}

func inlineCredentialConfig(t *testing.T) (NodeConfig, crypto.PrivKey) {
	t.Helper()
	priv, _, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := crypto.MarshalPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return NodeConfig{
		Mode: "endpoint", TunIP: "10.200.0.2/24", ClusterID: "../../untrusted-cluster",
		DataKeyContent:     strings.Repeat("01", 32),
		IdentityKeyContent: base64.StdEncoding.EncodeToString(encoded),
	}, priv
}

func requirePrivateMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != want {
		t.Fatalf("%s permissions = %o, want %o", path, info.Mode().Perm(), want)
	}
}

func TestSandboxPaths(t *testing.T) {
	root := credentialSandbox(t)
	path, err := ResolveDataPath("profiles/nested/profiles.json")
	if err != nil {
		t.Fatal(err)
	}
	if path != filepath.Join(root, "profiles", "nested", "profiles.json") {
		t.Fatalf("unexpected data path %q", path)
	}
	for _, dir := range []string{root, filepath.Dir(filepath.Dir(path)), filepath.Dir(path)} {
		requirePrivateMode(t, dir, 0700)
	}
	key, err := ResolveKeyPath("nested/identity.key", "")
	if err != nil {
		t.Fatal(err)
	}
	if key != filepath.Join(root, "keys", "nested", "identity.key") {
		t.Fatalf("unexpected key path %q", key)
	}
	requirePrivateMode(t, filepath.Dir(key), 0700)
	defaultKey, err := ResolveKeyPath("", "identity-endpoint.key")
	if err != nil || defaultKey != filepath.Join(root, "keys", "identity-endpoint.key") {
		t.Fatalf("default key = %q, %v", defaultKey, err)
	}
	for _, input := range []string{"..", "../outside", "nested/../../outside"} {
		if _, err := ResolveDataPath(input); err == nil {
			t.Errorf("accepted escaping data path %q", input)
		}
		if _, err := ResolveKeyPath(input, ""); err == nil {
			t.Errorf("accepted escaping key path %q", input)
		}
	}
	absolute := filepath.Join(t.TempDir(), "local", "identity.key")
	if got, err := ResolveKeyPath(absolute, ""); err != nil || got != absolute {
		t.Fatalf("explicit local key = %q, %v", got, err)
	}
	if _, err := ResolveDataPath(absolute); err == nil {
		t.Fatal("accepted absolute data path")
	}
	outside := t.TempDir()
	link := filepath.Join(root, "escape")
	if err := os.Symlink(outside, link); err == nil {
		if _, err := ResolveDataPath("escape/secret"); err == nil {
			t.Fatal("accepted symlink escape")
		}
	} else if runtime.GOOS != "windows" {
		t.Fatal(err)
	}
}

func TestSandboxDefaultAndStorageErrors(t *testing.T) {
	credentialSandbox(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	SetDataDir("")
	root, err := GetDataDir()
	if err != nil || root != filepath.Join(home, ".config", "p2p-vpn") {
		t.Fatalf("default root = %q, %v", root, err)
	}
	blocked := filepath.Join(t.TempDir(), "not-a-directory")
	if err := os.WriteFile(blocked, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	SetDataDir(filepath.Join(blocked, "child"))
	if _, err := GetDataDir(); err == nil {
		t.Fatal("ignored data-root creation failure")
	}
	if _, err := ResolveKeyPath("nested/key", ""); err == nil {
		t.Fatal("ignored key-parent creation failure")
	}
}

func TestPrepareInlineCredentialsAndDualSignature(t *testing.T) {
	root := credentialSandbox(t)
	cfg, wantKey := inlineCredentialConfig(t)
	ca, caPriv, err := pki.GenerateCAKeys()
	if err != nil {
		t.Fatal(err)
	}
	caRaw, err := ca.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	cfg.CaKeyContent = string(pem.EncodeToMemory(&pem.Block{Type: "ML-DSA-87 PUBLIC KEY", Bytes: caRaw}))
	cfg.CaKeyPath = filepath.Join(t.TempDir(), "must-not-be-read")
	pid, err := peer.IDFromPrivateKey(wantKey)
	if err != nil {
		t.Fatal(err)
	}
	signatures, err := pki.GenerateDualSignatures(caPriv, pid, cfg.TunIP)
	if err != nil {
		t.Fatal(err)
	}
	cfg.NodeSigContent = string(signatures)
	gotKey, dataKey, err := prepareNodeCredentials(&cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !gotKey.Equals(wantKey) {
		t.Fatal("inline identity was replaced by another provider")
	}
	stored, err := os.ReadFile(cfg.IdentityPath)
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := crypto.MarshalPrivateKey(wantKey)
	if err != nil || !bytes.Equal(stored, canonical) {
		t.Fatalf("persisted identity differs from canonical inline key: %v", err)
	}
	if cfg.IdentityPath != filepath.Join(root, "keys", "identity-endpoint.key") {
		t.Fatalf("identity not resolved before signature: %q", cfg.IdentityPath)
	}
	if !bytes.Equal(pki.NodeSignature, signatures) {
		t.Fatal("dual signature PEM was decoded or truncated")
	}
	for _, hideIP := range []bool{false, true} {
		selected := pki.SelectSignatureForHandshake(pki.NodeSignature, hideIP)
		block, _ := pem.Decode([]byte(selected))
		wantType := "ML-DSA-87 ROUTING SIGNATURE"
		if hideIP {
			wantType = "ML-DSA-87 SIGNATURE"
		}
		if block == nil || block.Type != wantType {
			t.Fatalf("selected signature does not match hideIP=%v", hideIP)
		}
	}
	if len(dataKey) != 32 || pki.CAPubKey == nil || dataAEAD == nil {
		t.Fatal("cipher or CA not initialized")
	}
	for _, path := range []string{cfg.IdentityPath, cfg.DataKeyPath, filepath.Join(root, "keys", "identity-endpoint.key-sig.pem")} {
		requirePrivateMode(t, path, 0600)
		rel, err := filepath.Rel(root, path)
		if err != nil || !filepath.IsLocal(rel) {
			t.Fatalf("artifact escaped sandbox: %s", path)
		}
	}
}

func TestPrepareCredentialValidationErrors(t *testing.T) {
	credentialSandbox(t)
	base, _ := inlineCredentialConfig(t)
	cases := []struct {
		name   string
		change func(*NodeConfig)
	}{
		{"identity-base64", func(c *NodeConfig) { c.IdentityKeyContent = "not base64!" }},
		{"identity-key", func(c *NodeConfig) { c.IdentityKeyContent = base64.StdEncoding.EncodeToString([]byte("not a key")) }},
		{"inline-ca-overrides-path", func(c *NodeConfig) { c.CaKeyContent = "bad CA"; c.CaKeyPath = "ignored" }},
		{"short-data-key", func(c *NodeConfig) { c.DataKeyContent = "0102" }},
		{"missing-tun", func(c *NodeConfig) { c.TunIP = "" }},
		{"invalid-tun", func(c *NodeConfig) { c.TunIP = "not-a-cidr" }},
		{"ipv6-tun", func(c *NodeConfig) { c.TunIP = "fd00::1/64" }},
		{"signature-empty-block", func(c *NodeConfig) {
			c.NodeSigContent = string(pem.EncodeToMemory(&pem.Block{Type: "ML-DSA-87 SIGNATURE", Bytes: []byte("short")}))
		}},
		{"signature-unknown-block", func(c *NodeConfig) {
			c.NodeSigContent = string(pem.EncodeToMemory(&pem.Block{Type: "UNKNOWN", Bytes: make([]byte, mldsa87.SignatureSize)}))
		}},
		{"signature-hex-short", func(c *NodeConfig) { c.NodeSigContent = hex.EncodeToString([]byte("short")) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := base
			tc.change(&cfg)
			if _, _, err := prepareNodeCredentials(&cfg); err == nil {
				t.Fatal("accepted malformed credentials")
			}
		})
	}
}

func TestPrepareFileInputsAndArtifactErrors(t *testing.T) {
	root := credentialSandbox(t)
	cfg, _ := inlineCredentialConfig(t)
	keyPath := filepath.Join(t.TempDir(), "local-data.hex")
	if err := os.WriteFile(keyPath, []byte(cfg.DataKeyContent), 0600); err != nil {
		t.Fatal(err)
	}
	cfg.DataKeyContent = keyPath
	ca, _, err := pki.GenerateCAKeys()
	if err != nil {
		t.Fatal(err)
	}
	caRaw, err := ca.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	caPath, err := ResolveKeyPath("nested/ca.pub", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(caPath, caRaw, 0600); err != nil {
		t.Fatal(err)
	}
	cfg.CaKeyPath = "nested/ca.pub"
	sigPath := filepath.Join(t.TempDir(), "signature.hex")
	signature := []byte(strings.Repeat("ab", mldsa87.SignatureSize))
	if err := os.WriteFile(sigPath, signature, 0600); err != nil {
		t.Fatal(err)
	}
	cfg.NodeSigContent = sigPath
	if _, _, err := prepareNodeCredentials(&cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.CaKeyPath != caPath || !bytes.Equal(pki.NodeSignature, signature) {
		t.Fatal("file-backed credentials did not resolve or retain contents")
	}
	cfg.NodeSigContent = string(pem.EncodeToMemory(&pem.Block{Type: "ML-DSA-87 SIGNATURE", Bytes: make([]byte, mldsa87.SignatureSize)}))
	blocked := filepath.Join(root, "keys", "identity-endpoint.key-sig.pem")
	if err := os.Mkdir(blocked, 0700); err != nil {
		t.Fatal(err)
	}
	if _, _, err := prepareNodeCredentials(&cfg); err == nil {
		t.Fatal("ignored signature artifact write failure")
	}
}

func TestInvalidInlineIdentityPreservesExistingKey(t *testing.T) {
	credentialSandbox(t)
	cfg, _ := inlineCredentialConfig(t)
	if _, _, err := prepareNodeCredentials(&cfg); err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(cfg.IdentityPath)
	if err != nil {
		t.Fatal(err)
	}
	cfg.IdentityKeyContent = base64.StdEncoding.EncodeToString([]byte("invalid replacement"))
	if _, _, err := prepareNodeCredentials(&cfg); err == nil {
		t.Fatal("accepted invalid inline replacement")
	}
	retained, err := os.ReadFile(cfg.IdentityPath)
	if err != nil || !bytes.Equal(retained, original) {
		t.Fatalf("invalid replacement changed existing identity: %v", err)
	}
}
