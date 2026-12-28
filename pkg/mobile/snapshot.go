package mobile

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"github.com/google/uuid"
	"github.com/kevinpthorne/p2p-vpn/pkg/api"
	"github.com/kevinpthorne/p2p-vpn/pkg/pki"
	"github.com/kevinpthorne/p2p-vpn/pkg/vpn"
	"github.com/libp2p/go-libp2p/core/crypto"
)

// snapshot is intentionally self-contained: immutable bytes pin all credentials,
// including the canonical private identity, not paths into mutable shared files.
type snapshot struct {
	Version int         `json:"version"`
	Profile api.Profile `json:"profile"`
}

type snapshotDescriptor struct {
	ProfileID    string `json:"profile_id"`
	Revision     string `json:"revision"`
	SnapshotPath string `json:"snapshot_path"`
}

func profileJSON(p api.Profile) (string, error) {
	value, err := json.Marshal(p)
	return string(value), err
}

func privateDir(path string) error {
	if err := os.MkdirAll(path, 0700); err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("native private directory is not a real directory")
	}
	return os.Chmod(path, 0700)
}

func (e *Engine) PrepareIOSProfile(profileID string) (string, error) {
	e.transition.Lock()
	defer e.transition.Unlock()
	e.mu.Lock()
	provider, stopped := e.provider, e.serverStopped
	e.mu.Unlock()
	if provider || stopped {
		return "", errors.New("only a live management engine may prepare profiles")
	}
	p, err := e.currentServer().PreparedProfile(profileID)
	if err != nil {
		return "", err
	}
	if p.AllowedPeersPath != "" || p.ExtDNS != "" {
		return "", errors.New("iOS snapshots cannot contain allow-list or external DNS script paths")
	}
	p.IdentityPath, p.CaKeyPath = "", ""
	if err := validateSnapshotProfile(p); err != nil {
		return "", err
	}
	if !filepath.IsLocal(p.ID) || strings.ContainsAny(p.ID, `/\\`) || p.ID == "." {
		return "", errors.New("invalid snapshot profile ID")
	}
	content, err := json.Marshal(snapshot{Version: 1, Profile: p})
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(content)
	revision := hex.EncodeToString(digest[:])
	relative := filepath.Join("ios-sessions", p.ID+"-"+revision+".json")
	if err := privateDir(filepath.Join(e.root, "ios-sessions")); err != nil {
		return "", err
	}
	path := filepath.Join(e.root, relative)
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if os.IsExist(err) {
		existing, readErr := readSnapshot(e.root, relative)
		if readErr != nil {
			return "", readErr
		}
		if !bytes.Equal(existing, content) {
			return "", errors.New("immutable snapshot already exists with different bytes")
		}
	} else if err != nil {
		return "", err
	} else {
		_, writeErr := file.Write(content)
		if writeErr == nil {
			writeErr = file.Sync()
		}
		if writeErr == nil {
			writeErr = file.Chmod(0400)
		}
		writeErr = errors.Join(writeErr, file.Close())
		if writeErr != nil {
			return "", errors.Join(writeErr, os.Remove(path))
		}
	}
	result, err := json.Marshal(snapshotDescriptor{ProfileID: p.ID, Revision: revision, SnapshotPath: filepath.ToSlash(relative)})
	return string(result), err
}

func readSnapshot(root, relative string) ([]byte, error) {
	if !filepath.IsLocal(relative) {
		return nil, errors.New("snapshot path must be relative to the shared data root")
	}
	parts := strings.Split(filepath.Clean(relative), string(filepath.Separator))
	if len(parts) != 2 || parts[0] != "ios-sessions" || filepath.Ext(parts[1]) != ".json" {
		return nil, errors.New("snapshot must be an ios-sessions JSON file")
	}
	path := root
	for _, part := range parts {
		path = filepath.Join(path, part)
		info, err := os.Lstat(path)
		if err != nil {
			return nil, err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, errors.New("snapshot path contains a symbolic link")
		}
	}
	// Root.Open enforces containment even if a path component changes after Lstat.
	dir, err := os.OpenRoot(root)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	file, err := dir.Open(relative)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > 4<<20 {
		return nil, errors.New("invalid or oversized snapshot file")
	}
	return io.ReadAll(io.LimitReader(file, (4<<20)+1))
}

func validateSnapshotProfile(p api.Profile) error {
	if p.Mode != "endpoint" {
		return errors.New("native packet tunnels require endpoint mode")
	}
	if p.Masquerade {
		return errors.New("native packet tunnels do not support Linux gateway masquerading")
	}
	if p.IdentityPath != "" || p.CaKeyPath != "" || p.AllowedPeersPath != "" || p.ExtDNS != "" {
		return errors.New("snapshot contains host paths")
	}
	if p.IdentityKeyContent == "" {
		return errors.New("snapshot must pin a private identity")
	}
	identity, err := base64.StdEncoding.DecodeString(p.IdentityKeyContent)
	if err != nil {
		return fmt.Errorf("snapshot identity: %w", err)
	}
	key, err := crypto.UnmarshalPrivateKey(identity)
	if err != nil {
		return fmt.Errorf("snapshot identity: %w", err)
	}
	canonical, err := crypto.MarshalPrivateKey(key)
	if err != nil {
		return err
	}
	if !bytes.Equal(canonical, identity) {
		return errors.New("snapshot identity is not canonical")
	}
	if p.CaKeyContent != "" {
		if _, err := pki.ParsePublicKeyPEM([]byte(p.CaKeyContent)); err != nil {
			return err
		}
	}
	if p.NodeSigContent != "" {
		if err := pki.ValidateNodeSignature([]byte(p.NodeSigContent)); err != nil {
			return err
		}
	}
	dataKey, err := hex.DecodeString(p.DataKey)
	if err != nil || len(dataKey) != 32 {
		return errors.New("snapshot requires an inline 32-byte hex data key")
	}
	ip, err := netip.ParsePrefix(p.TunIP)
	if err != nil || !ip.Addr().Is4() {
		return errors.New("snapshot requires an IPv4 TUN address")
	}
	for _, cidr := range p.IgnoredSubnets {
		prefix, err := netip.ParsePrefix(cidr)
		if err != nil || !prefix.Addr().Is4() {
			return errors.New("snapshot contains an invalid ignored subnet")
		}
	}
	for _, cidr := range strings.Split(p.Advertise, ",") {
		if strings.TrimSpace(cidr) == "" {
			continue
		}
		prefix, err := netip.ParsePrefix(strings.TrimSpace(cidr))
		if err != nil || !prefix.Addr().Is4() {
			return errors.New("snapshot contains an invalid advertised subnet")
		}
	}
	return nil
}

func (e *Engine) StartIOSPacketTunnelSnapshot(snapshotPath string, revision string) error {
	e.transition.Lock()
	e.mu.Lock()
	unavailable := e.bridge != nil || e.adapter != nil || e.httpServer != nil || e.serverStopped || e.stops != 0
	ctx := e.sessionContext
	e.mu.Unlock()
	if unavailable {
		e.transition.Unlock()
		return errors.New("engine is not available for a provider session")
	}
	// Read and verify the pinned bytes before creating or changing any runtime root.
	content, err := readSnapshot(e.root, snapshotPath)
	if err != nil {
		e.transition.Unlock()
		return err
	}
	digest := sha256.Sum256(content)
	if len(revision) != 64 || revision != hex.EncodeToString(digest[:]) {
		e.transition.Unlock()
		return errors.New("snapshot revision mismatch")
	}
	var pinned snapshot
	decoder := json.NewDecoder(bytes.NewReader(content))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&pinned); err != nil {
		e.transition.Unlock()
		return err
	}
	if err := decoder.Decode(new(interface{})); err != io.EOF {
		e.transition.Unlock()
		return errors.New("snapshot contains trailing JSON")
	}
	if pinned.Version != 1 {
		e.transition.Unlock()
		return errors.New("unsupported snapshot version")
	}
	if err := validateSnapshotProfile(pinned.Profile); err != nil {
		e.transition.Unlock()
		return err
	}
	parent := filepath.Join(e.root, "ios-runtime")
	if err := privateDir(parent); err != nil {
		e.transition.Unlock()
		return err
	}
	dir, err := os.MkdirTemp(parent, "session-")
	if err != nil {
		e.transition.Unlock()
		return err
	}
	s, _, err := serverAtRoot(dir)
	if err == nil {
		err = e.configureServer(s, true)
	}
	if err == nil {
		err = s.SetRuntimeSession(uuid.NewString(), revision)
	}
	if err != nil {
		_ = os.RemoveAll(dir)
		e.transition.Unlock()
		return err
	}
	tun := vpn.NewChannelTun("ios-packet-flow", e.callback)
	e.mu.Lock()
	e.server, e.channel, e.adapter = s, tun, tun
	e.profileID, e.runtimeRoot, e.provider = pinned.Profile.ID, dir, true
	e.mu.Unlock()
	p := pinned.Profile
	// Give the core only session-local paths, even for generated signature/key
	// artifacts. StartNode deliberately does not read/write profiles.json.
	p.IdentityPath = filepath.Join(dir, "keys", "identity-endpoint.key")
	cfg := nodeConfig(p)
	err = s.StartNode(ctx, p, cfg)
	if err != nil {
		err = errors.Join(err, e.stopTunnelLocked(), s.Stop())
	}
	e.transition.Unlock()
	e.notifyStatus()
	return err
}

func nodeConfig(p api.Profile) vpn.NodeConfig {
	return vpn.NodeConfig{
		Mode: p.Mode, ClusterID: p.ClusterID, Port: p.Port, TunIP: p.TunIP,
		Advertise: p.Advertise, DryRun: p.DryRun, IdentityPath: p.IdentityPath,
		Masquerade:         p.Masquerade,
		IdentityKeyContent: p.IdentityKeyContent, CaKeyContent: p.CaKeyContent,
		NodeSigContent: p.NodeSigContent, DataKeyContent: p.DataKey,
		IgnoredSubnets: append([]string(nil), p.IgnoredSubnets...), AcceptExitNode: p.AcceptExitNode,
		RelayAddrs: append([]string(nil), p.RelayAddrs...), DisableIPAuth: p.DisableIPAuth,
		RelayMaxReservations:       p.RelayMaxReservations,
		RelayMaxReservationsPerIP:  p.RelayMaxReservationsPerIP,
		RelayMaxReservationsPerASN: p.RelayMaxReservationsPerASN,
		AutoRelayBackoff:           p.AutoRelayBackoff, AutoRelayBootDelay: p.AutoRelayBootDelay,
		AutoRelayMinCandidates: p.AutoRelayMinCandidates,
	}
}
