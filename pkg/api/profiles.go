package api

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/google/uuid"
	"github.com/kevinpthorne/p2p-vpn/pkg/identity"
	"github.com/kevinpthorne/p2p-vpn/pkg/pki"
	"github.com/libp2p/go-libp2p/core/crypto"
)

var errProfileNotFound = errors.New("profile not found")

type Profile struct {
	ID                         string   `json:"id"`
	Name                       string   `json:"name"`
	Mode                       string   `json:"mode"`
	ClusterID                  string   `json:"cluster_id"`
	Port                       int      `json:"port"`
	DryRun                     bool     `json:"dry_run"`
	TunIP                      string   `json:"tun_ip"`
	Advertise                  string   `json:"advertise"`
	Masquerade                 bool     `json:"masquerade,omitempty"`
	DataKey                    string   `json:"data_key"`
	IdentityPath               string   `json:"identity_path"`
	CaKeyPath                  string   `json:"ca_key_path"`
	CaKeyContent               string   `json:"ca_key_content,omitempty"`
	IdentityKeyContent         string   `json:"identity_key_content,omitempty"`
	IgnoredSubnets             []string `json:"ignored_subnets,omitempty"`
	AcceptExitNode             bool     `json:"accept_exit_node,omitempty"`
	NodeSigContent             string   `json:"node_sig_content"`
	AllowedPeersPath           string   `json:"allowed_peers_path"`
	RelayAddrs                 []string `json:"relay_addrs"`
	ExtDNS                     string   `json:"ext_dns"`
	DisableIPAuth              bool     `json:"disable_ip_auth"`
	RelayMaxReservations       int      `json:"relay_max_reservations"`
	RelayMaxReservationsPerIP  int      `json:"relay_max_reservations_per_ip"`
	RelayMaxReservationsPerASN int      `json:"relay_max_reservations_per_asn"`
	AutoRelayBackoff           int      `json:"autorelay_backoff"`
	AutoRelayBootDelay         int      `json:"autorelay_boot_delay"`
	AutoRelayMinCandidates     int      `json:"autorelay_min_candidates"`
}

type ProfileList struct {
	Profiles []Profile `json:"profiles"`
}

func cloneProfile(p Profile) Profile {
	p.RelayAddrs = append([]string(nil), p.RelayAddrs...)
	p.IgnoredSubnets = append([]string(nil), p.IgnoredSubnets...)
	return p
}

func privateDirectory(path string) error {
	if err := os.MkdirAll(path, 0700); err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("private directory is not a real directory: %s", path)
	}
	return os.Chmod(path, 0700)
}

// resolveDataPath uses the root captured by NewServer, never the process root.
func (s *Server) resolveDataPath(name string) (string, error) {
	if s.storageErr != nil {
		return "", s.storageErr
	}
	if !filepath.IsLocal(name) {
		return "", fmt.Errorf("path escapes data directory: %q", name)
	}
	if err := privateDirectory(s.dataDir); err != nil {
		return "", err
	}
	path := s.dataDir
	parts := strings.Split(filepath.Clean(name), string(filepath.Separator))
	for i, part := range parts {
		path = filepath.Join(path, part)
		info, err := os.Lstat(path)
		if err != nil && !os.IsNotExist(err) {
			return "", err
		}
		if err == nil && info.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("sandbox path contains symbolic link: %s", path)
		}
		if i < len(parts)-1 {
			if err := privateDirectory(path); err != nil {
				return "", err
			}
		}
	}
	return path, nil
}

func (s *Server) resolveKeyPath(path, defaultName string) (string, error) {
	if s.storageErr != nil {
		return "", s.storageErr
	}
	if path == "" {
		path = defaultName
	}
	if path == "" {
		return "", errors.New("key path is empty")
	}
	if filepath.IsAbs(path) {
		path = filepath.Clean(path)
		if relative, err := filepath.Rel(s.dataDir, path); err == nil && filepath.IsLocal(relative) {
			return s.resolveDataPath(relative)
		}
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			return "", err
		}
		return path, nil
	}
	if !filepath.IsLocal(path) {
		return "", fmt.Errorf("key path escapes keys directory: %q", path)
	}
	return s.resolveDataPath(filepath.Join("keys", path))
}

func (s *Server) getProfilesFilePath() (string, error) { return s.resolveDataPath("profiles.json") }

func (s *Server) loadProfiles() (ProfileList, error) {
	path, err := s.getProfilesFilePath()
	if err != nil {
		return ProfileList{}, err
	}
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return ProfileList{Profiles: []Profile{}}, nil
	}
	if err != nil {
		return ProfileList{}, err
	}
	if err := os.Chmod(path, 0600); err != nil {
		return ProfileList{}, err
	}
	var list ProfileList
	if err := json.Unmarshal(data, &list); err != nil {
		return ProfileList{}, err
	}
	if list.Profiles == nil {
		list.Profiles = []Profile{}
	}
	return list, nil
}

func atomicPrivateWrite(path string, data []byte) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".p2pvpn-*")
	if err != nil {
		return err
	}
	name := file.Name()
	defer os.Remove(name)
	if err := file.Chmod(0600); err != nil {
		file.Close()
		return err
	}
	if _, err := file.Write(data); err != nil {
		file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

func (s *Server) saveProfiles(list ProfileList) error {
	path, err := s.getProfilesFilePath()
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	return atomicPrivateWrite(path, data)
}

func decodeProfileJSON(r *http.Request, target any) error {
	decoder := json.NewDecoder(r.Body)
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		if err == nil {
			return errors.New("expected a single JSON value")
		}
		return err
	}
	return nil
}

func canonicalProfileCIDRs(values []string) ([]string, error) {
	out := make([]string, 0, len(values))
	seen := make(map[string]bool, len(values))
	for _, value := range values {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(value))
		if err != nil || !prefix.Addr().Is4() {
			return nil, fmt.Errorf("invalid IPv4 CIDR: %q", value)
		}
		cidr := prefix.Masked().String()
		if !seen[cidr] {
			out = append(out, cidr)
			seen[cidr] = true
		}
	}
	return out, nil
}

func decodeInlineIdentity(content string) (crypto.PrivKey, error) {
	data, err := base64.StdEncoding.DecodeString(strings.TrimSpace(content))
	if err != nil {
		return nil, fmt.Errorf("invalid identity base64: %w", err)
	}
	key, err := crypto.UnmarshalPrivateKey(data)
	if err != nil {
		return nil, fmt.Errorf("invalid private identity: %w", err)
	}
	return key, nil
}

func inlineDataKey(content string) (string, error) {
	key, err := hex.DecodeString(strings.TrimSpace(content))
	if err != nil || len(key) != 32 {
		return "", errors.New("data key must be 32 bytes (64 hexadecimal characters)")
	}
	return hex.EncodeToString(key), nil
}

// Local profile JSON historically permits credential filenames as well as inline
// values. Portable imports deliberately do not use this filename classification.
func credentialFilename(value string) bool {
	return !strings.ContainsAny(value, "\r\n\t ") && (strings.ContainsAny(value, "/\\.") || filepath.IsAbs(value))
}

func (s *Server) validateProfile(p *Profile) error {
	if p.Mode == "" {
		p.Mode = "endpoint"
	}
	if p.Mode != "endpoint" && p.Mode != "relay" {
		return fmt.Errorf("unsupported mode %q", p.Mode)
	}
	if p.TunIP != "" {
		prefix, err := netip.ParsePrefix(p.TunIP)
		if err != nil || !prefix.Addr().Is4() {
			return errors.New("TUN address must be an IPv4 CIDR")
		}
	}
	if p.Advertise != "" {
		values, err := canonicalProfileCIDRs(strings.Split(p.Advertise, ","))
		if err != nil {
			return err
		}
		p.Advertise = strings.Join(values, ",")
	}
	if p.Masquerade && (p.Mode != "endpoint" || p.DryRun || p.Advertise == "") {
		return errors.New("masquerading requires endpoint mode, a real Linux TUN, and advertised IPv4 subnets")
	}
	var err error
	p.IgnoredSubnets, err = canonicalProfileCIDRs(p.IgnoredSubnets)
	if err != nil {
		return err
	}
	if p.CaKeyContent != "" {
		if _, err := pki.ParsePublicKeyPEM([]byte(p.CaKeyContent)); err != nil {
			return fmt.Errorf("invalid inline CA: %w", err)
		}
	}
	if p.IdentityKeyContent != "" {
		if _, err := decodeInlineIdentity(p.IdentityKeyContent); err != nil {
			return err
		}
	}
	if p.NodeSigContent != "" {
		if err := pki.ValidateNodeSignature([]byte(p.NodeSigContent)); err != nil && (!credentialFilename(p.NodeSigContent) || strings.Contains(p.NodeSigContent, "-----BEGIN")) {
			return err
		}
	}
	if p.DataKey != "" {
		if _, err := inlineDataKey(p.DataKey); err != nil && !credentialFilename(p.DataKey) {
			return err
		}
	}
	return nil
}

func (s *Server) lookupProfile(id string) (Profile, error) {
	list, err := s.loadProfiles()
	if err != nil {
		return Profile{}, err
	}
	for _, p := range list.Profiles {
		if p.ID == id {
			return cloneProfile(p), nil
		}
	}
	return Profile{}, errProfileNotFound
}

func (s *Server) handleProfiles(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost && r.Method != http.MethodDelete {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.transitionMu.Lock()
	defer s.transitionMu.Unlock()
	var p Profile
	if r.Method == http.MethodPost {
		if err := decodeProfileJSON(r, &p); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := s.validateProfile(&p); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
	}
	list, err := s.loadProfiles()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	switch r.Method {
	case http.MethodGet:
		s.mu.Lock()
		if s.SelectedProfileID == "" && len(list.Profiles) > 0 {
			s.SelectedProfileID = list.Profiles[0].ID
		}
		s.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(list)
	case http.MethodPost:
		if p.ID == "" {
			p.ID = uuid.NewString()
		}
		found := false
		for i := range list.Profiles {
			if list.Profiles[i].ID == p.ID {
				list.Profiles[i] = cloneProfile(p)
				found = true
				break
			}
		}
		if !found {
			list.Profiles = append(list.Profiles, cloneProfile(p))
		}
		if err := s.saveProfiles(list); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"id": p.ID})
	case http.MethodDelete:
		id := r.URL.Query().Get("id")
		if id == "" {
			http.Error(w, "missing id parameter", http.StatusBadRequest)
			return
		}
		s.mu.Lock()
		running := s.ActiveNode != nil && s.ActiveProfile != nil && s.ActiveProfile.ID == id
		s.mu.Unlock()
		if s.delegated() {
			status, err := s.delegatedStatus(r.Context())
			if err != nil {
				http.Error(w, err.Error(), http.StatusServiceUnavailable)
				return
			}
			connected, _ := status["connected"].(bool)
			running = connected && status["active_profile_id"] == id
		}
		if running {
			http.Error(w, "cannot delete a running profile", http.StatusConflict)
			return
		}
		index := -1
		for i := range list.Profiles {
			if list.Profiles[i].ID == id {
				index = i
				break
			}
		}
		if index < 0 {
			http.Error(w, errProfileNotFound.Error(), http.StatusNotFound)
			return
		}
		list.Profiles = append(list.Profiles[:index], list.Profiles[index+1:]...)
		if err := s.saveProfiles(list); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		s.mu.Lock()
		if s.SelectedProfileID == id {
			s.SelectedProfileID = ""
			if len(list.Profiles) > 0 {
				s.SelectedProfileID = list.Profiles[0].ID
			}
		}
		s.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]bool{"success": true})
	}
}

func (s *Server) handleProfilesActive(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		ProfileID string `json:"profile_id"`
	}
	if err := decodeProfileJSON(r, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.transitionMu.Lock()
	defer s.transitionMu.Unlock()
	if _, err := s.lookupProfile(req.ProfileID); err != nil {
		code := http.StatusInternalServerError
		if errors.Is(err, errProfileNotFound) {
			code = http.StatusNotFound
		}
		http.Error(w, err.Error(), code)
		return
	}
	s.mu.Lock()
	s.SelectedProfileID = req.ProfileID
	s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]bool{"success": true})
}

func (s *Server) readKeyFile(path string) ([]byte, error) {
	resolved, err := s.resolveKeyPath(path, "")
	if err != nil {
		return nil, err
	}
	content, err := os.ReadFile(resolved)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(resolved, 0600); err != nil {
		return nil, err
	}
	return content, nil
}

// portableCredentials materializes only explicitly referenced credentials. It
// never generates an identity, consults hardware, or modifies a saved profile.
func (s *Server) portableCredentials(p Profile) (Profile, error) {
	p = cloneProfile(p)
	if p.AllowedPeersPath != "" {
		return Profile{}, errors.New("portable profiles cannot represent an allowed-peers file")
	}
	if p.CaKeyContent == "" && p.CaKeyPath != "" {
		content, err := s.readKeyFile(p.CaKeyPath)
		if err != nil {
			return Profile{}, fmt.Errorf("read CA: %w", err)
		}
		p.CaKeyContent = string(content)
	}
	if p.CaKeyContent != "" {
		key, err := pki.ParsePublicKeyPEM([]byte(p.CaKeyContent))
		if err != nil {
			return Profile{}, fmt.Errorf("invalid CA: %w", err)
		}
		p.CaKeyContent = string(pem.EncodeToMemory(&pem.Block{Type: "ML-DSA-87 PUBLIC KEY", Bytes: key.Bytes()}))
	}
	if p.IdentityKeyContent == "" && p.IdentityPath != "" {
		content, err := s.readKeyFile(p.IdentityPath)
		if err != nil {
			return Profile{}, fmt.Errorf("read file identity (hardware identities are not exportable): %w", err)
		}
		key, err := crypto.UnmarshalPrivateKey(content)
		if err != nil {
			return Profile{}, fmt.Errorf("decode file identity: %w", err)
		}
		canonical, err := crypto.MarshalPrivateKey(key)
		if err != nil {
			return Profile{}, err
		}
		p.IdentityKeyContent = base64.StdEncoding.EncodeToString(canonical)
	}
	if p.IdentityKeyContent != "" {
		key, err := decodeInlineIdentity(p.IdentityKeyContent)
		if err != nil {
			return Profile{}, err
		}
		canonical, err := crypto.MarshalPrivateKey(key)
		if err != nil {
			return Profile{}, err
		}
		p.IdentityKeyContent = base64.StdEncoding.EncodeToString(canonical)
	}
	if p.NodeSigContent != "" && pki.ValidateNodeSignature([]byte(p.NodeSigContent)) != nil {
		content, err := s.readKeyFile(p.NodeSigContent)
		if err != nil {
			return Profile{}, fmt.Errorf("read signature: %w", err)
		}
		p.NodeSigContent = string(content)
	}
	if p.DataKey != "" {
		canonical, err := inlineDataKey(p.DataKey)
		if err != nil {
			content, readErr := s.readKeyFile(p.DataKey)
			if readErr != nil {
				return Profile{}, fmt.Errorf("read data key: %w", readErr)
			}
			canonical, err = inlineDataKey(string(content))
			if err != nil {
				return Profile{}, err
			}
		}
		p.DataKey = canonical
	}
	p.CaKeyPath, p.IdentityPath = "", ""
	if err := s.validateProfile(&p); err != nil {
		return Profile{}, err
	}
	// Unlike ordinary CRUD, export must contain actual inline values, never paths.
	if p.NodeSigContent != "" {
		if err := pki.ValidateNodeSignature([]byte(p.NodeSigContent)); err != nil {
			return Profile{}, err
		}
	}
	return p, nil
}

func (s *Server) handleProfilesExport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.transitionMu.Lock()
	defer s.transitionMu.Unlock()
	p, err := s.lookupProfile(r.URL.Query().Get("id"))
	if err != nil {
		code := http.StatusInternalServerError
		if errors.Is(err, errProfileNotFound) {
			code = http.StatusNotFound
		}
		http.Error(w, err.Error(), code)
		return
	}
	if p.AllowedPeersPath != "" {
		http.Error(w, "portable profiles cannot represent an allowed-peers file", http.StatusBadRequest)
		return
	}
	if err := s.validateProfile(&p); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	p, err = s.portableCredentials(p)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	p.Mode = "endpoint"
	name := strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' || r == '_' {
			return r
		}
		return '-'
	}, p.Name)
	name = strings.Trim(name, "-")
	if name == "" {
		name = "profile"
	}
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": name + ".p2pvpn"}))
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(p)
}

func (s *Server) handleProfilesImport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var p Profile
	if err := decodeProfileJSON(r, &p); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	// Reject path-only credentials before any filesystem operation. Sender paths
	// are metadata only when the corresponding portable credential is present.
	if p.AllowedPeersPath != "" || (p.IdentityPath != "" && p.IdentityKeyContent == "") || (p.CaKeyPath != "" && p.CaKeyContent == "") {
		http.Error(w, "import requires inline credentials and no allowed-peers path", http.StatusBadRequest)
		return
	}
	if p.DataKey != "" {
		if _, err := inlineDataKey(p.DataKey); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
	}
	if p.NodeSigContent != "" {
		if err := pki.ValidateNodeSignature([]byte(p.NodeSigContent)); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
	}
	if err := s.validateProfile(&p); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	p.ID = uuid.NewString()
	p.IdentityPath, p.CaKeyPath = "", ""
	s.transitionMu.Lock()
	defer s.transitionMu.Unlock()
	list, err := s.loadProfiles()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	var materialized string
	if p.IdentityKeyContent != "" {
		key, err := decodeInlineIdentity(p.IdentityKeyContent)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		path, err := s.resolveKeyPath("identity-"+p.ID+".key", "")
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if err := identity.NewFileProvider(path).SaveIdentity(key); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		materialized, p.IdentityPath, p.IdentityKeyContent = path, path, ""
	}
	list.Profiles = append(list.Profiles, p)
	if err := s.saveProfiles(list); err != nil {
		if materialized != "" {
			err = errors.Join(err, os.Remove(materialized))
		}
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"id": p.ID, "name": p.Name})
}

// prepareProfile is called with transitionMu held. Its returned identity is the
// exact file-backed identity used for status, native snapshots and connection.
func (s *Server) prepareProfile(profile Profile) (Profile, error) {
	p := cloneProfile(profile)
	if err := s.validateProfile(&p); err != nil {
		return Profile{}, err
	}
	path, err := s.resolveKeyPath(p.IdentityPath, "identity-endpoint.key")
	if err != nil {
		return Profile{}, err
	}
	var key crypto.PrivKey
	if p.IdentityKeyContent != "" {
		key, err = decodeInlineIdentity(p.IdentityKeyContent)
		if err == nil {
			err = identity.NewFileProvider(path).SaveIdentity(key)
		}
	} else {
		key, err = identity.NewFileProvider(path).GetIdentity()
	}
	if err != nil {
		return Profile{}, err
	}
	canonical, err := crypto.MarshalPrivateKey(key)
	if err != nil {
		return Profile{}, err
	}
	p.IdentityPath = path
	p.IdentityKeyContent = base64.StdEncoding.EncodeToString(canonical)
	// Use the export materializer for CA/data/signatures without exporting or
	// changing mode. Preserve allow-list policy for local connections.
	allowed := p.AllowedPeersPath
	p.AllowedPeersPath = ""
	prepared, err := s.portableCredentials(p)
	if err != nil {
		return Profile{}, err
	}
	prepared.IdentityPath = path
	if allowed != "" {
		prepared.AllowedPeersPath, err = s.resolveKeyPath(allowed, "")
		if err != nil {
			return Profile{}, err
		}
	}
	if profile.ID != "" && (profile.IdentityPath != path || profile.IdentityKeyContent != "") {
		list, err := s.loadProfiles()
		if err != nil {
			return Profile{}, err
		}
		for i := range list.Profiles {
			if list.Profiles[i].ID == profile.ID {
				list.Profiles[i].IdentityPath, list.Profiles[i].IdentityKeyContent = path, ""
				if err := s.saveProfiles(list); err != nil {
					return Profile{}, err
				}
				break
			}
		}
	}
	return prepared, nil
}

// PreparedProfile materializes credentials for a native snapshot or connection.
// Internal transition owners use prepareProfile directly to avoid nested locks.
func (s *Server) PreparedProfile(profileID string) (Profile, error) {
	s.transitionMu.Lock()
	defer s.transitionMu.Unlock()
	p, err := s.lookupProfile(profileID)
	if err != nil {
		return Profile{}, err
	}
	return s.prepareProfile(p)
}
