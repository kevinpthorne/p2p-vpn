package vpn

import (
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

var dataDirectory struct {
	sync.RWMutex
	path string
}

// SetDataDir selects the process data root. An empty path restores the default.
// Filesystem errors are returned by GetDataDir and the resolving helpers.
func SetDataDir(dir string) {
	dataDirectory.Lock()
	dataDirectory.path = dir
	dataDirectory.Unlock()
}

// GetDataDir resolves and creates the private data root.
func GetDataDir() (string, error) {
	dataDirectory.RLock()
	dir := dataDirectory.path
	dataDirectory.RUnlock()
	return prepareDataDir(dir)
}

func prepareDataDir(dir string) (string, error) {
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("resolve home directory: %w", err)
		}
		dir = filepath.Join(home, ".config", "p2p-vpn")
	}
	root, err := filepath.Abs(dir)
	if err != nil {
		return "", fmt.Errorf("resolve data directory: %w", err)
	}
	if err := os.MkdirAll(root, 0700); err != nil {
		return "", fmt.Errorf("create data directory: %w", err)
	}
	info, err := os.Lstat(root)
	if err != nil {
		return "", err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("data directory must not be a symbolic link: %s", root)
	}
	if err := os.Chmod(root, 0700); err != nil {
		return "", fmt.Errorf("protect data directory: %w", err)
	}
	return root, nil
}

// ResolveDataPath creates private parents for a relative path beneath the root.
func ResolveDataPath(subpath string) (string, error) {
	root, err := GetDataDir()
	if err != nil {
		return "", err
	}
	return resolvePrivatePath(root, subpath)
}

// ResolveKeyPath resolves relative paths beneath keys/. Explicit absolute paths
// are retained for local callers and are never redirected into the sandbox.
func ResolveKeyPath(p, defaultName string) (string, error) {
	return resolveKeyPathIn("", p, defaultName)
}

func resolveKeyPathIn(root, p, defaultName string) (string, error) {
	if p == "" {
		p = defaultName
	}
	if p == "" {
		return "", fmt.Errorf("key path is empty")
	}
	if filepath.IsAbs(p) {
		p = filepath.Clean(p)
		if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
			return "", fmt.Errorf("create key directory: %w", err)
		}
		return p, nil
	}
	var err error
	if root == "" {
		root, err = GetDataDir()
	} else {
		root, err = prepareDataDir(root)
	}
	if err != nil {
		return "", err
	}
	keys, err := resolvePrivatePath(root, "keys/")
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(keys, 0700); err != nil {
		return "", err
	}
	if err := os.Chmod(keys, 0700); err != nil {
		return "", err
	}
	return resolvePrivatePath(keys, p)
}

func resolvePrivatePath(root, subpath string) (string, error) {
	clean := filepath.Clean(subpath)
	if !filepath.IsLocal(clean) {
		return "", fmt.Errorf("path escapes data directory: %q", subpath)
	}
	if clean == "." {
		return root, nil
	}
	parts := strings.Split(clean, string(filepath.Separator))
	path := root
	for i, part := range parts {
		path = filepath.Join(path, part)
		info, err := os.Lstat(path)
		if err != nil && !os.IsNotExist(err) {
			return "", err
		}
		if err == nil && info.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("sandbox path must not contain symbolic links: %s", path)
		}
		if i == len(parts)-1 {
			break
		}
		if err := os.MkdirAll(path, 0700); err != nil {
			return "", err
		}
		if err := os.Chmod(path, 0700); err != nil {
			return "", err
		}
	}
	return path, nil
}

func MakeMockUDPPacket(srcIP, destIP net.IP, payload []byte) []byte {
	totalLen := 20 + 8 + len(payload)
	pkt := make([]byte, totalLen)

	// IP Header
	pkt[0] = 0x45
	pkt[1] = 0x00
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	binary.BigEndian.PutUint16(pkt[4:6], 0)
	binary.BigEndian.PutUint16(pkt[6:8], 0x4000)
	pkt[8] = 64
	pkt[9] = 17 // UDP
	copy(pkt[12:16], srcIP.To4())
	copy(pkt[16:20], destIP.To4())

	// UDP Header
	binary.BigEndian.PutUint16(pkt[20:22], 12345) // Src Port
	binary.BigEndian.PutUint16(pkt[22:24], 9999)  // Dest Port
	binary.BigEndian.PutUint16(pkt[24:26], uint16(8+len(payload)))
	binary.BigEndian.PutUint16(pkt[26:28], 0)

	// Payload
	copy(pkt[28:], payload)

	return pkt
}
