package mobile

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kevinpthorne/p2p-vpn/pkg/pki"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
)

func runtimeRequest(t *testing.T, e *Engine, operation, session string, extra map[string]any) map[string]any {
	t.Helper()
	message := map[string]any{"version": 1, "request_id": "mobile-test-request", "operation": operation, "session_id": session}
	for key, value := range extra {
		message[key] = value
	}
	encoded, err := json.Marshal(message)
	if err != nil {
		t.Fatal(err)
	}
	response, err := e.HandleRuntimeMessage(string(encoded))
	if err != nil {
		t.Fatal(err)
	}
	var reply map[string]any
	if err := json.Unmarshal([]byte(response), &reply); err != nil {
		t.Fatal(err)
	}
	if reply["request_id"] != "mobile-test-request" {
		t.Fatalf("lost request correlation: %s", response)
	}
	return reply
}

func TestIOSSnapshotPinsIdentityCredentialsAndRuntimeRoot(t *testing.T) {
	management := mobileTestEngine(t, &testCallback{})
	p := saveProfile(t, management, basicProfile())
	// Preparation, not export, must generate the blank-path identity first.
	initial, err := management.currentServer().PreparedProfile(p.ID)
	if err != nil {
		t.Fatal(err)
	}
	privateBytes, err := base64.StdEncoding.DecodeString(initial.IdentityKeyContent)
	if err != nil {
		t.Fatal(err)
	}
	privateKey, err := crypto.UnmarshalPrivateKey(privateBytes)
	if err != nil {
		t.Fatal(err)
	}
	pid, err := peer.IDFromPrivateKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, signingKey, err := pki.GenerateCAKeys()
	if err != nil {
		t.Fatal(err)
	}
	signatures, err := pki.GenerateDualSignatures(signingKey, pid, "10.200.0.2")
	if err != nil {
		t.Fatal(err)
	}
	p.IdentityPath = initial.IdentityPath
	p.CaKeyContent = string(pem.EncodeToMemory(&pem.Block{Type: "ML-DSA-87 PUBLIC KEY", Bytes: ca.Bytes()}))
	p.NodeSigContent = string(signatures)
	p = saveProfile(t, management, p)
	descriptorJSON, err := management.PrepareIOSProfile(p.ID)
	if err != nil {
		t.Fatal(err)
	}
	var descriptor snapshotDescriptor
	if err := json.Unmarshal([]byte(descriptorJSON), &descriptor); err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(filepath.Join(management.root, descriptor.SnapshotPath))
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(content)
	if descriptor.Revision != hex.EncodeToString(digest[:]) {
		t.Fatal("revision does not hash stored bytes")
	}
	var pinned snapshot
	if err := json.Unmarshal(content, &pinned); err != nil {
		t.Fatal(err)
	}
	if pinned.Profile.IdentityPath != "" || pinned.Profile.CaKeyPath != "" || pinned.Profile.AllowedPeersPath != "" {
		t.Fatal("snapshot retained sender host paths")
	}
	if pinned.Profile.IdentityKeyContent != initial.IdentityKeyContent {
		t.Fatal("snapshot changed identity")
	}
	if strings.Count(pinned.Profile.NodeSigContent, "-----BEGIN ML-DSA-87") != 2 {
		t.Fatal("snapshot lost dual signatures")
	}
	info, err := os.Stat(filepath.Join(management.root, descriptor.SnapshotPath))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm()&0077 != 0 || info.Mode().Perm()&0222 != 0 {
		t.Fatalf("snapshot is not private and immutable: %v", info.Mode())
	}
	second, err := management.PrepareIOSProfile(p.ID)
	if err != nil || second != descriptorJSON {
		t.Fatalf("identical preparation changed pinned revision: %s %v", second, err)
	}
	// A later management edit must not change this provider's pinned runtime.
	p.Name, p.TunIP, p.IdentityPath = "Mutable edit", "10.210.0.2/24", "different.key"
	p = saveProfile(t, management, p)
	profilesBefore, err := os.ReadFile(filepath.Join(management.root, "profiles.json"))
	if err != nil {
		t.Fatal(err)
	}
	identityBefore, err := os.ReadFile(initial.IdentityPath)
	if err != nil {
		t.Fatal(err)
	}
	callback := &testCallback{}
	provider, err := NewEngine(management.root, callback)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := provider.StopAPIServer(); err != nil {
			t.Error(err)
		}
	})
	if err := provider.StartIOSPacketTunnelSnapshot(descriptor.SnapshotPath, descriptor.Revision); err != nil {
		t.Fatal(err)
	}
	if err := provider.StartAPIServer(0); err == nil {
		t.Fatal("extension was allowed to bind a management listener")
	}
	status := runtimeRequest(t, provider, "status", "", nil)
	if status["success"] != true {
		t.Fatalf("status failed: %#v", status)
	}
	result := status["result"].(map[string]any)
	session := result["session_id"].(string)
	if result["profile_revision"] != descriptor.Revision || result["local_peer_id"] != pid.String() || result["virtual_ip"] != "10.200.0.2/24" || result["active_profile"] != "Mobile regression" {
		t.Fatalf("provider did not use pinned credentials: %#v", result)
	}
	node := provider.currentServer().CurrentNode()
	if node == nil || node.Config.DataDir == management.root || !strings.HasPrefix(node.Config.IdentityPath, provider.runtimeRoot+string(filepath.Separator)) {
		t.Fatal("runtime did not isolate generated artifacts")
	}
	if _, err := os.Stat(filepath.Join(provider.runtimeRoot, "profiles.json")); !os.IsNotExist(err) {
		t.Fatalf("extension wrote profiles: %v", err)
	}
	reply := runtimeRequest(t, provider, "routes.select", session, map[string]any{"profile_id": p.ID, "ignored_subnets": []string{"10.100.1.0/24"}, "accept_exit_node": true})
	if reply["success"] != true {
		t.Fatalf("runtime policy failed: %#v", reply)
	}
	profilesAfter, err := os.ReadFile(filepath.Join(management.root, "profiles.json"))
	if err != nil || !bytes.Equal(profilesBefore, profilesAfter) {
		t.Fatalf("provider changed management profiles: %v", err)
	}
	identityAfter, err := os.ReadFile(initial.IdentityPath)
	if err != nil || !bytes.Equal(identityBefore, identityAfter) {
		t.Fatalf("provider overwrote shared credentials: %v", err)
	}
	runtimeRoot := provider.runtimeRoot
	if err := provider.StopTunnel(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(runtimeRoot); !os.IsNotExist(err) {
		t.Fatalf("stopped session artifacts remain: %v", err)
	}
	if err := provider.StartIOSPacketTunnelSnapshot(descriptor.SnapshotPath, descriptor.Revision); err != nil {
		t.Fatal(err)
	}
	stale := runtimeRequest(t, provider, "routes.select", session, map[string]any{"profile_id": p.ID, "ignored_subnets": []string{}, "accept_exit_node": false})
	if stale["success"] != false || stale["error"].(map[string]any)["code"] != "stale_session" {
		t.Fatalf("old session mutated restarted provider: %#v", stale)
	}
	fresh := runtimeRequest(t, provider, "status", "", nil)["result"].(map[string]any)
	if fresh["session_id"] == session {
		t.Fatal("restarted provider reused a session UUID")
	}
	if w := request(t, nativeHandler(management.currentServer()), http.MethodGet, "/api/profiles", nil); w.Code != http.StatusOK {
		t.Fatal(w.Body.String())
	}
}

func TestIOSSnapshotRejectsLinuxGatewayMasquerading(t *testing.T) {
	management := mobileTestEngine(t, &testCallback{})
	p := basicProfile()
	p.DryRun, p.Masquerade, p.Advertise = false, true, "172.24.1.0/24"
	p = saveProfile(t, management, p)
	if descriptor, err := management.PrepareIOSProfile(p.ID); err == nil || descriptor != "" {
		t.Fatalf("Linux-only gateway profile produced an iOS snapshot: %s %v", descriptor, err)
	}
	if _, err := os.Stat(filepath.Join(management.root, "ios-sessions")); !os.IsNotExist(err) {
		t.Fatalf("unsupported gateway profile created snapshot storage: %v", err)
	}
}
