package identity

import (
	"bytes"
	"crypto/rand"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/libp2p/go-libp2p/core/crypto"
)

func TestFileProviderPersistsAndTightensIdentity(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "identity.key")
	provider := NewFileProvider(path)
	first, err := provider.GetIdentity()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	second, err := provider.GetIdentity()
	if err != nil || !first.Equals(second) {
		t.Fatalf("identity did not survive reload: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
		t.Fatalf("identity mode = %o", info.Mode().Perm())
	}
}

func TestFileProviderDoesNotReplaceUnreadableOrInvalidIdentity(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "identity.key")
	invalid := []byte("not an identity")
	if err := os.WriteFile(path, invalid, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewFileProvider(path).GetIdentity(); err == nil {
		t.Fatal("invalid existing identity was silently replaced")
	}
	got, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(got, invalid) {
		t.Fatalf("old invalid identity changed: %v", err)
	}
	if _, err := NewFileProvider(dir).GetIdentity(); err == nil {
		t.Fatal("ignored existing identity read failure")
	}
	blockedParent := filepath.Join(dir, "blocked-parent")
	if err := os.WriteFile(blockedParent, invalid, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewFileProvider(filepath.Join(blockedParent, "identity.key")).GetIdentity(); err == nil {
		t.Fatal("ignored identity persistence failure")
	}
}

func TestFileProviderAtomicReplacement(t *testing.T) {
	provider := NewFileProvider(filepath.Join(t.TempDir(), "identity.key"))
	original, _, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := provider.SaveIdentity(original); err != nil {
		t.Fatal(err)
	}
	replacement, _, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := provider.SaveIdentity(replacement); err != nil {
		t.Fatal(err)
	}
	loaded, err := provider.GetIdentity()
	if err != nil || !replacement.Equals(loaded) {
		t.Fatalf("replacement not persisted: %v", err)
	}
	// An existing directory cannot be replaced by a key file. Failed atomic
	// replacement must preserve that target and remove the temporary file.
	blocked := filepath.Join(t.TempDir(), "existing-directory")
	if err := os.Mkdir(blocked, 0700); err != nil {
		t.Fatal(err)
	}
	if err := NewFileProvider(blocked).SaveIdentity(replacement); err == nil {
		t.Fatal("ignored identity rename failure")
	}
	entries, err := os.ReadDir(filepath.Dir(blocked))
	if err != nil || len(entries) != 1 || entries[0].Name() != filepath.Base(blocked) {
		t.Fatalf("failed replacement left temporary artifacts: %v", err)
	}
}
