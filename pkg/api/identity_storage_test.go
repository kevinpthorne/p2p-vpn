package api

import (
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/kevinpthorne/p2p-vpn/pkg/identity"
)

func TestIdentityRegenerationPreservesOldKeyOnFailure(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("requires effective POSIX directory permissions")
	}
	s := profileTestServer(t)
	// Explicit local identities outside the sandbox remain supported. Their
	// parent permissions must not be changed by a server path resolver.
	dir := t.TempDir()
	path := filepath.Join(dir, "existing.key")
	if _, err := identity.NewFileProvider(path).GetIdentity(); err != nil {
		t.Fatal(err)
	}
	old, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0700)
	response := profileRequest(t, s, http.MethodPost, "/api/identities/generate", map[string]string{"path": path})
	requireProfileStatus(t, response, http.StatusInternalServerError)
	current, err := os.ReadFile(path)
	if err != nil || string(current) != string(old) {
		t.Fatalf("failed regeneration destroyed the old identity: %v", err)
	}
	info, err := os.Stat(dir)
	if err != nil || info.Mode().Perm() != 0500 {
		t.Fatal("identity resolution weakened external parent permissions")
	}
}
