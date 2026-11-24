package identity

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/libp2p/go-libp2p/core/crypto"
)

// FileProvider implements the Provider interface for file-backed identities.
type FileProvider struct {
	Path string
}

func NewFileProvider(path string) *FileProvider {
	return &FileProvider{
		Path: path,
	}
}

func (p *FileProvider) GetIdentity() (crypto.PrivKey, error) {
	data, err := os.ReadFile(p.Path)
	if err == nil {
		priv, err := crypto.UnmarshalPrivateKey(data)
		if err != nil {
			return nil, fmt.Errorf("decode identity %q: %w", p.Path, err)
		}
		if err := os.Chmod(p.Path, 0600); err != nil {
			return nil, fmt.Errorf("protect identity %q: %w", p.Path, err)
		}
		return priv, nil
	}
	if !os.IsNotExist(err) {
		return nil, fmt.Errorf("read identity %q: %w", p.Path, err)
	}
	priv, _, err := crypto.GenerateKeyPair(crypto.RSA, 2048)
	if err != nil {
		return nil, err
	}
	if err := p.SaveIdentity(priv); err != nil {
		return nil, err
	}
	return priv, nil
}

// SaveIdentity atomically replaces a file identity only after its complete
// canonical libp2p encoding has been written to a private file.
func (p *FileProvider) SaveIdentity(priv crypto.PrivKey) error {
	data, err := crypto.MarshalPrivateKey(priv)
	if err != nil {
		return fmt.Errorf("marshal identity: %w", err)
	}
	dir := filepath.Dir(p.Path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("create identity directory: %w", err)
	}
	file, err := os.CreateTemp(dir, ".identity-*")
	if err != nil {
		return fmt.Errorf("create identity file: %w", err)
	}
	name := file.Name()
	defer os.Remove(name)
	if _, err := file.Write(data); err != nil {
		file.Close()
		return fmt.Errorf("write identity: %w", err)
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return fmt.Errorf("sync identity: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close identity: %w", err)
	}
	if err := os.Rename(name, p.Path); err != nil {
		return fmt.Errorf("replace identity: %w", err)
	}
	return nil
}
