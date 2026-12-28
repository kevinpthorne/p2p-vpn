package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"mime"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/kevinpthorne/p2p-vpn/pkg/identity"
	"github.com/kevinpthorne/p2p-vpn/pkg/pki"
	"github.com/kevinpthorne/p2p-vpn/pkg/vpn"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
)

func profileTestServer(t *testing.T) *Server {
	t.Helper()
	oldRoot, err := vpn.GetDataDir()
	if err != nil {
		t.Fatal(err)
	}
	oldCA, oldSignature := pki.CAPubKey, pki.NodeSignature
	vpn.SetDataDir(t.TempDir())
	s := NewServer()
	t.Cleanup(func() {
		if err := s.Stop(); err != nil {
			t.Error(err)
		}
		vpn.SetDataDir(oldRoot)
		pki.CAPubKey, pki.NodeSignature = oldCA, oldSignature
	})
	return s
}

func profileRequest(t *testing.T, s *Server, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var data []byte
	if body != nil {
		var err error
		data, err = json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
	}
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, httptest.NewRequest(method, path, bytes.NewReader(data)))
	return w
}

func requireProfileStatus(t *testing.T, w *httptest.ResponseRecorder, code int) {
	t.Helper()
	if w.Code != code {
		t.Fatalf("HTTP %d, wanted %d: %s", w.Code, code, w.Body.String())
	}
}

func fixtureProfile(t *testing.T, s *Server) (Profile, string) {
	t.Helper()
	path, err := s.resolveKeyPath("fixture.key", "")
	if err != nil {
		t.Fatal(err)
	}
	key, err := identity.NewFileProvider(path).GetIdentity()
	if err != nil {
		t.Fatal(err)
	}
	pid, err := peer.IDFromPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	ca, signingKey, err := pki.GenerateCAKeys()
	if err != nil {
		t.Fatal(err)
	}
	caPath, err := s.resolveKeyPath("ca.pub", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "ML-DSA-87 PUBLIC KEY", Bytes: ca.Bytes()}), 0644); err != nil {
		t.Fatal(err)
	}
	signature, err := pki.GenerateDualSignatures(signingKey, pid, "10.200.0.2")
	if err != nil {
		t.Fatal(err)
	}
	sigPath, err := s.writeSignatureFile(path, string(signature))
	if err != nil {
		t.Fatal(err)
	}
	dataPath, err := s.resolveKeyPath("fixture-data.key", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dataPath, []byte("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\n"), 0644); err != nil {
		t.Fatal(err)
	}
	return Profile{Name: "Client / \"portable\"", Mode: "endpoint", ClusterID: "api-profile-test", DryRun: true, TunIP: "10.200.0.2/24", DataKey: dataPath, IdentityPath: path, CaKeyPath: caPath, NodeSigContent: sigPath, RelayAddrs: []string{}, AutoRelayBackoff: 11, AutoRelayBootDelay: 12, AutoRelayMinCandidates: 2}, pid.String()
}

type profileRouteObserver struct {
	mu      sync.Mutex
	routes  map[string]bool
	failAdd string
	onAdd   func(string) error
}

func (o *profileRouteObserver) OnConfigure(string) error { return nil }
func (o *profileRouteObserver) OnAddRoute(cidr string) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if cidr == o.failAdd {
		return errors.New("route rejected by fixture")
	}
	if o.onAdd != nil {
		if err := o.onAdd(cidr); err != nil {
			return err
		}
	}
	o.routes[cidr] = true
	return nil
}
func (o *profileRouteObserver) OnDeleteRoute(cidr string) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	delete(o.routes, cidr)
	return nil
}
func (o *profileRouteObserver) installed(cidr string) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.routes[cidr]
}

func TestProfileExportImportAndRoutesAPI(t *testing.T) {
	s := profileTestServer(t)
	observer := &profileRouteObserver{routes: map[string]bool{}}
	if err := s.SetTunFactory(func(Profile) (vpn.TunInterface, func(), error) {
		return vpn.NewChannelTun("api-profile-test", observer), nil, nil
	}); err != nil {
		t.Fatal(err)
	}
	original, originalPeerID := fixtureProfile(t, s)
	created := profileRequest(t, s, http.MethodPost, "/api/profiles", original)
	requireProfileStatus(t, created, http.StatusOK)
	var result map[string]string
	if err := json.Unmarshal(created.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	original.ID = result["id"]
	exported := profileRequest(t, s, http.MethodGet, "/api/profiles/export?id="+original.ID, nil)
	requireProfileStatus(t, exported, http.StatusOK)
	_, params, err := mime.ParseMediaType(exported.Header().Get("Content-Disposition"))
	if err != nil || !strings.HasSuffix(params["filename"], ".p2pvpn") || strings.ContainsAny(params["filename"], "/\r\n") {
		t.Fatalf("unsafe attachment: %v %v", params, err)
	}
	var portable Profile
	if err := json.Unmarshal(exported.Body.Bytes(), &portable); err != nil {
		t.Fatal(err)
	}
	if portable.IdentityPath != "" || portable.CaKeyPath != "" || portable.IdentityKeyContent == "" || portable.CaKeyContent == "" {
		t.Fatalf("not portable: %+v", portable)
	}
	if portable.Mode != "endpoint" || portable.Advertise != "" || portable.AutoRelayBackoff != original.AutoRelayBackoff {
		t.Fatal("export lost profile fields")
	}
	if err := pki.ValidateNodeSignature([]byte(portable.NodeSigContent)); err != nil {
		t.Fatal(err)
	}
	if strings.Count(portable.NodeSigContent, "-----BEGIN ML-DSA-87") != 2 {
		t.Fatal("export discarded a dual-signature block")
	}
	unchanged, err := s.Profile(original.ID)
	if err != nil || unchanged.IdentityPath != original.IdentityPath || unchanged.NodeSigContent != original.NodeSigContent {
		t.Fatalf("export mutated stored profile: %v", err)
	}
	imported := profileRequest(t, s, http.MethodPost, "/api/profiles/import", portable)
	requireProfileStatus(t, imported, http.StatusOK)
	if err := json.Unmarshal(imported.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	id := result["id"]
	if id == "" || id == original.ID {
		t.Fatal("import reused profile ID")
	}
	saved, err := s.Profile(id)
	if err != nil {
		t.Fatal(err)
	}
	if saved.IdentityKeyContent != "" || saved.IdentityPath == "" {
		t.Fatal("import did not materialize and clear inline private identity")
	}
	info, err := os.Stat(saved.IdentityPath)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("identity mode: %v %v", info, err)
	}
	pid, err := getPeerIDFromKey(saved.IdentityPath)
	if err != nil || pid != originalPeerID {
		t.Fatalf("identity changed: %q %v", pid, err)
	}
	// A fresh server under the same root must recover everything from storage.
	fresh := NewServer()
	defer fresh.Stop()
	prepared, err := fresh.PreparedProfile(id)
	if err != nil || prepared.IdentityKeyContent != portable.IdentityKeyContent || prepared.CaKeyContent != portable.CaKeyContent {
		t.Fatalf("profile not restartable: %v", err)
	}
	requireProfileStatus(t, profileRequest(t, s, http.MethodPost, "/api/profiles/active", map[string]string{"profile_id": id}), http.StatusOK)
	policy := map[string]any{"profile_id": id, "ignored_subnets": []string{"10.100.1.42/24"}, "accept_exit_node": true}
	requireProfileStatus(t, profileRequest(t, s, http.MethodPost, "/api/routes/select", policy), http.StatusOK)
	status := profileRequest(t, s, http.MethodGet, "/api/status", nil)
	requireProfileStatus(t, status, http.StatusOK)
	var state struct {
		Connected bool     `json:"connected"`
		Ignored   []string `json:"ignored_subnets"`
		Exit      bool     `json:"accept_exit_node"`
	}
	if err := json.Unmarshal(status.Body.Bytes(), &state); err != nil {
		t.Fatal(err)
	}
	if state.Connected || !state.Exit || !reflect.DeepEqual(state.Ignored, []string{"10.100.1.0/24"}) {
		t.Fatalf("disconnected selected policy: %s", status.Body.String())
	}
	if err := s.ConnectProfile(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	node := s.ActiveNode
	runningPeerID := s.ActivePeerID
	s.mu.Unlock()
	if node == nil || runningPeerID != originalPeerID {
		t.Fatalf("running identity diverged: %s", runningPeerID)
	}
	gatewayKey, _, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	gateway, err := peer.IDFromPrivateKey(gatewayKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := node.RoutingTable.RegisterPeer(gateway, "10.200.0.1", []string{"10.100.1.0/24", "0.0.0.0/0"}, node.Tun); err != nil {
		t.Fatal(err)
	}
	if observer.installed("10.100.1.0/24") || !observer.installed("0.0.0.0/0") {
		t.Fatal("saved policy not applied to actual adapter")
	}
	policy["ignored_subnets"], policy["accept_exit_node"] = []string{}, false
	requireProfileStatus(t, profileRequest(t, s, http.MethodPost, "/api/routes/select", policy), http.StatusOK)
	if !observer.installed("10.100.1.0/24") || observer.installed("0.0.0.0/0") {
		t.Fatal("live policy failed to reconcile actual adapter")
	}
	if got, ok := node.RoutingTable.LookupPeer(net.ParseIP("10.100.1.25")); !ok || got != gateway {
		t.Fatal("accepted subnet not forwarded")
	}
	requireProfileStatus(t, profileRequest(t, s, http.MethodDelete, "/api/profiles?id="+id, nil), http.StatusConflict)
	if err := s.Disconnect(); err != nil {
		t.Fatal(err)
	}
	if err := s.ConnectProfile(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	if err := s.Disconnect(); err != nil {
		t.Fatal(err)
	}
}

func TestProfilesRejectMalformedAndSenderPaths(t *testing.T) {
	s := profileTestServer(t)
	valid, _ := fixtureProfile(t, s)
	portable, err := s.portableCredentials(valid)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		change func(*Profile)
	}{
		{"mode", func(p *Profile) { p.Mode = "gateway" }},
		{"identity", func(p *Profile) { p.IdentityKeyContent = base64.StdEncoding.EncodeToString([]byte("not a libp2p key")) }},
		{"CA", func(p *Profile) { p.CaKeyContent = "bad CA" }},
		{"signature", func(p *Profile) { p.NodeSigContent = "0102" }},
		{"signature-type", func(p *Profile) {
			p.NodeSigContent = strings.ReplaceAll(p.NodeSigContent, "ML-DSA-87 SIGNATURE", "CERTIFICATE")
		}},
		{"CIDR", func(p *Profile) { p.IgnoredSubnets = []string{"not a CIDR"} }},
		{"advertisement", func(p *Profile) { p.Advertise = "::/0" }},
		{"data-key", func(p *Profile) { p.DataKey = "0011" }},
		{"masquerade-relay", func(p *Profile) { p.Mode, p.DryRun, p.Advertise, p.Masquerade = "relay", false, "172.24.1.0/24", true }},
		{"masquerade-dry-run", func(p *Profile) {
			p.Mode, p.DryRun, p.Advertise, p.Masquerade = "endpoint", true, "172.24.1.0/24", true
		}},
		{"masquerade-no-subnet", func(p *Profile) { p.Mode, p.DryRun, p.Advertise, p.Masquerade = "endpoint", false, "", true }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := cloneProfile(portable)
			tc.change(&p)
			for _, path := range []string{"/api/profiles", "/api/profiles/import"} {
				requireProfileStatus(t, profileRequest(t, s, http.MethodPost, path, p), http.StatusBadRequest)
			}
		})
	}
	for _, change := range []func(*Profile){
		func(p *Profile) { p.IdentityKeyContent = ""; p.IdentityPath = "/sender/identity.key" },
		func(p *Profile) { p.CaKeyContent = ""; p.CaKeyPath = "/sender/ca.pub" },
		func(p *Profile) { p.NodeSigContent = "/sender/signature.sig" },
		func(p *Profile) { p.DataKey = "/sender/data.key" },
		func(p *Profile) { p.AllowedPeersPath = "/sender/allowed.json" },
	} {
		p := cloneProfile(portable)
		change(&p)
		requireProfileStatus(t, profileRequest(t, s, http.MethodPost, "/api/profiles/import", p), http.StatusBadRequest)
	}
	// Inline values win; these deliberately impossible sender paths must never
	// be opened, even when their parent is not a directory.
	sender := filepath.Join(t.TempDir(), "not-directory")
	if err := os.WriteFile(sender, []byte("sentinel"), 0600); err != nil {
		t.Fatal(err)
	}
	portable.IdentityPath, portable.CaKeyPath = filepath.Join(sender, "identity.key"), filepath.Join(sender, "ca.pub")
	requireProfileStatus(t, profileRequest(t, s, http.MethodPost, "/api/profiles/import", portable), http.StatusOK)
	list, err := s.loadProfiles()
	if err != nil || len(list.Profiles) != 1 {
		t.Fatalf("invalid import wrote profiles: %+v %v", list, err)
	}
}

func TestProfileExportMissingCredentialsAndMethods(t *testing.T) {
	s := profileTestServer(t)
	for _, path := range []string{"/api/profiles/export", "/api/profiles/import"} {
		requireProfileStatus(t, profileRequest(t, s, http.MethodPut, path, nil), http.StatusMethodNotAllowed)
	}
	requireProfileStatus(t, profileRequest(t, s, http.MethodGet, "/api/profiles/export?id=missing", nil), http.StatusNotFound)
	for _, p := range []Profile{
		{ID: "identity", IdentityPath: "missing.key"}, {ID: "CA", CaKeyPath: "missing.pub"},
		{ID: "signature", NodeSigContent: "missing.sig"}, {ID: "data", DataKey: "missing.key"},
	} {
		if err := s.saveProfiles(ProfileList{Profiles: []Profile{p}}); err != nil {
			t.Fatal(err)
		}
		requireProfileStatus(t, profileRequest(t, s, http.MethodGet, "/api/profiles/export?id="+p.ID, nil), http.StatusInternalServerError)
	}
	if err := s.saveProfiles(ProfileList{Profiles: []Profile{{ID: "optional", Mode: "relay", Advertise: "10.1.0.0/16"}}}); err != nil {
		t.Fatal(err)
	}
	w := profileRequest(t, s, http.MethodGet, "/api/profiles/export?id=optional", nil)
	requireProfileStatus(t, w, http.StatusOK)
	var p Profile
	if err := json.Unmarshal(w.Body.Bytes(), &p); err != nil {
		t.Fatal(err)
	}
	if p.IdentityKeyContent != "" || p.IdentityPath != "" || p.Mode != "endpoint" || p.Advertise != "10.1.0.0/16" {
		t.Fatal("optional export generated identity or lost advertisement")
	}
	path := filepath.Join(s.dataDir, "keys", "identity-endpoint.key")
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("export generated optional identity: %v", err)
	}
}

func TestScopedProfileStorageAndBlankIdentity(t *testing.T) {
	s := profileTestServer(t)
	originalRoot := s.dataDir
	if err := os.Chmod(originalRoot, 0755); err != nil {
		t.Fatal(err)
	}
	redirectedRoot := t.TempDir()
	vpn.SetDataDir(redirectedRoot)
	generated := profileRequest(t, s, http.MethodPost, "/api/identities/generate", map[string]string{"path": ""})
	requireProfileStatus(t, generated, http.StatusOK)
	var result map[string]string
	if err := json.Unmarshal(generated.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result["path"] != filepath.Join(originalRoot, "keys", "identity-endpoint.key") || result["peer_id"] == "" {
		t.Fatalf("default identity escaped original root: %v", result)
	}
	info := profileRequest(t, s, http.MethodPost, "/api/identities/info", map[string]string{"path": ""})
	requireProfileStatus(t, info, http.StatusOK)
	if info.Body.String() != generated.Body.String() {
		t.Fatal("displayed identity differs from generated identity")
	}
	p := Profile{ID: "blank", Mode: "endpoint", ClusterID: "scoped-artifacts", DryRun: true, TunIP: "10.200.0.2/24", DataKey: strings.Repeat("01", 32)}
	if err := s.saveProfiles(ProfileList{Profiles: []Profile{p}}); err != nil {
		t.Fatal(err)
	}
	prepared, err := s.PreparedProfile(p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if prepared.IdentityPath != result["path"] {
		t.Fatal("blank connection did not use displayed default identity")
	}
	key, err := decodeInlineIdentity(prepared.IdentityKeyContent)
	if err != nil {
		t.Fatal(err)
	}
	pid, err := peer.IDFromPrivateKey(key)
	if err != nil || pid.String() != result["peer_id"] {
		t.Fatal("prepared identity hardware substitution")
	}
	ca, signingKey, err := pki.GenerateCAKeys()
	if err != nil {
		t.Fatal(err)
	}
	signature, err := pki.GenerateDualSignatures(signingKey, pid, "10.200.0.2")
	if err != nil {
		t.Fatal(err)
	}
	p.IdentityPath = prepared.IdentityPath
	p.CaKeyContent = string(pem.EncodeToMemory(&pem.Block{Type: "ML-DSA-87 PUBLIC KEY", Bytes: ca.Bytes()}))
	p.NodeSigContent = string(signature)
	if err := s.saveProfiles(ProfileList{Profiles: []Profile{p}}); err != nil {
		t.Fatal(err)
	}
	if err := s.ConnectProfile(context.Background(), p.ID); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	node := s.ActiveNode
	s.mu.Unlock()
	if node == nil || filepath.Dir(node.Config.DataKeyPath) != filepath.Join(originalRoot, "keys") {
		t.Fatal("connection redirected generated data-key artifact outside server root")
	}
	signatureArtifact := filepath.Join(originalRoot, "keys", filepath.Base(prepared.IdentityPath)+"-sig.pem")
	if content, err := os.ReadFile(signatureArtifact); err != nil || string(content) != string(signature) {
		t.Fatalf("signature artifact not retained beneath server root: %v", err)
	}
	entries, err := os.ReadDir(redirectedRoot)
	if err != nil || len(entries) != 0 {
		t.Fatalf("connection wrote artifacts beneath changed global root: %v %v", entries, err)
	}
	if err := s.Disconnect(); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{originalRoot, filepath.Join(originalRoot, "keys")} {
		st, err := os.Stat(path)
		if err != nil || st.Mode().Perm() != 0700 {
			t.Fatalf("directory not private: %s %v %v", path, st, err)
		}
	}
	profilePath, err := s.getProfilesFilePath()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(profilePath, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := s.loadProfiles(); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(profilePath)
	if err != nil || st.Mode().Perm() != 0600 {
		t.Fatalf("profiles not private: %v %v", st, err)
	}
	if _, err := s.resolveKeyPath("../escape.key", ""); err == nil {
		t.Fatal("relative identity escape accepted")
	}
	// A non-missing read error is surfaced, not mistaken for an absent key.
	bad := filepath.Join(originalRoot, "keys", "directory.key")
	if err := os.Mkdir(bad, 0700); err != nil {
		t.Fatal(err)
	}
	requireProfileStatus(t, profileRequest(t, s, http.MethodPost, "/api/identities/info", map[string]string{"path": bad}), http.StatusInternalServerError)
}

func TestProfileStorageFailureDoesNotOverwrite(t *testing.T) {
	s := profileTestServer(t)
	path, err := s.getProfilesFilePath()
	if err != nil {
		t.Fatal(err)
	}
	// A directory at the target makes replacement fail after the temporary
	// file is complete, independently of effective UID or permission bypass.
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(path, "preserve")
	if err := os.WriteFile(marker, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := s.saveProfiles(ProfileList{Profiles: []Profile{{ID: "not-saved"}}}); err == nil {
		t.Fatal("save unexpectedly succeeded")
	}
	data, err := os.ReadFile(marker)
	if err != nil || string(data) != "original" {
		t.Fatalf("failed replacement destroyed old target: %v", err)
	}
	matches, err := filepath.Glob(filepath.Join(s.dataDir, ".p2pvpn-*"))
	if err != nil || len(matches) != 0 {
		t.Fatalf("temporary profile files leaked: %v %v", matches, err)
	}
	requireProfileStatus(t, profileRequest(t, s, http.MethodPost, "/api/profiles/import", Profile{Name: "failure", Mode: "endpoint"}), http.StatusInternalServerError)
}

func TestLiveRoutesFailureAndPersistenceRollback(t *testing.T) {
	s := profileTestServer(t)
	observer := &profileRouteObserver{routes: map[string]bool{}}
	if err := s.SetTunFactory(func(Profile) (vpn.TunInterface, func(), error) {
		return vpn.NewChannelTun("rollback", observer), nil, nil
	}); err != nil {
		t.Fatal(err)
	}
	p := Profile{ID: "rollback", Mode: "endpoint", ClusterID: "rollback", DryRun: true, TunIP: "10.200.0.2/24", DataKey: strings.Repeat("02", 32)}
	if err := s.saveProfiles(ProfileList{Profiles: []Profile{p}}); err != nil {
		t.Fatal(err)
	}
	if err := s.ConnectProfile(context.Background(), p.ID); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	node := s.ActiveNode
	s.mu.Unlock()
	key, _, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pid, err := peer.IDFromPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := node.RoutingTable.RegisterPeer(pid, "10.200.0.1", []string{"10.100.1.0/24", "0.0.0.0/0"}, node.Tun); err != nil {
		t.Fatal(err)
	}
	policy := map[string]any{"profile_id": p.ID, "ignored_subnets": []string{}, "accept_exit_node": true}
	observer.mu.Lock()
	observer.failAdd = "0.0.0.0/0"
	observer.mu.Unlock()
	requireProfileStatus(t, profileRequest(t, s, http.MethodPost, "/api/routes/select", policy), http.StatusInternalServerError)
	if observer.installed("0.0.0.0/0") || node.RoutingTable.ShouldAcceptSubnet("0.0.0.0/0") {
		t.Fatal("failed route activation claimed success")
	}
	path, err := s.getProfilesFilePath()
	if err != nil {
		t.Fatal(err)
	}
	backup := path + ".backup"
	observer.mu.Lock()
	observer.failAdd = ""
	observer.onAdd = func(cidr string) error {
		if cidr != "0.0.0.0/0" {
			return nil
		}
		if err := os.Rename(path, backup); err != nil {
			return err
		}
		return os.Mkdir(path, 0700)
	}
	observer.mu.Unlock()
	requireProfileStatus(t, profileRequest(t, s, http.MethodPost, "/api/routes/select", policy), http.StatusInternalServerError)
	observer.mu.Lock()
	observer.onAdd = nil
	observer.mu.Unlock()
	if observer.installed("0.0.0.0/0") || node.RoutingTable.ShouldAcceptSubnet("0.0.0.0/0") || !observer.installed("10.100.1.0/24") {
		t.Fatal("save failure did not restore live policy")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(backup, path); err != nil {
		t.Fatal(err)
	}
	saved, err := s.Profile(p.ID)
	if err != nil || saved.AcceptExitNode {
		t.Fatalf("failed policy persisted: %v", err)
	}
}
