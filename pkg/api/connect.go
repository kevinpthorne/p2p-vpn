package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"runtime"
	"time"

	"github.com/kevinpthorne/p2p-vpn/pkg/vpn"
)

var errSessionRunning = errors.New("VPN is already running")
var errServerStopped = errors.New("API server is stopped")

func (s *Server) Profile(profileID string) (Profile, error) {
	s.transitionMu.Lock()
	defer s.transitionMu.Unlock()
	profile, err := s.lookupProfile(profileID)
	return cloneProfile(profile), err
}

func (s *Server) CurrentNode() *vpn.Node {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ActiveNode
}

func (s *Server) ConnectProfile(ctx context.Context, profileID string) error {
	s.transitionMu.Lock()
	defer s.transitionMu.Unlock()
	if err := s.canStart(); err != nil {
		return err
	}
	profile, err := s.lookupProfile(profileID)
	if err != nil {
		return err
	}
	profile, err = s.prepareProfile(profile)
	if err != nil {
		return err
	}
	return s.startNodeLocked(ctx, profile, configForProfile(profile))
}

func configForProfile(profile Profile) vpn.NodeConfig {
	return vpn.NodeConfig{
		Mode:                       profile.Mode,
		ClusterID:                  profile.ClusterID,
		Port:                       profile.Port,
		TunIP:                      profile.TunIP,
		Advertise:                  profile.Advertise,
		Masquerade:                 profile.Masquerade,
		RelayMaxReservations:       profile.RelayMaxReservations,
		RelayMaxReservationsPerIP:  profile.RelayMaxReservationsPerIP,
		RelayMaxReservationsPerASN: profile.RelayMaxReservationsPerASN,
		AutoRelayBackoff:           profile.AutoRelayBackoff,
		AutoRelayBootDelay:         profile.AutoRelayBootDelay,
		AutoRelayMinCandidates:     profile.AutoRelayMinCandidates,
		DryRun:                     profile.DryRun,
		IdentityPath:               profile.IdentityPath,
		IdentityKeyContent:         profile.IdentityKeyContent,
		CaKeyPath:                  profile.CaKeyPath,
		CaKeyContent:               profile.CaKeyContent,
		NodeSigContent:             profile.NodeSigContent,
		AllowedPeersPath:           profile.AllowedPeersPath,
		RelayAddrs:                 append([]string(nil), profile.RelayAddrs...),
		DisableIPAuth:              profile.DisableIPAuth,
		ExtDNS:                     profile.ExtDNS,
		DataKeyContent:             profile.DataKey,
		IgnoredSubnets:             append([]string(nil), profile.IgnoredSubnets...),
		AcceptExitNode:             profile.AcceptExitNode,
	}
}

// StartNode is the CLI entry point; unlike ConnectProfile it leaves identity
// acquisition to the core, preserving the CLI's hardware-first behavior.
func (s *Server) StartNode(ctx context.Context, profile Profile, cfg vpn.NodeConfig) error {
	s.transitionMu.Lock()
	defer s.transitionMu.Unlock()
	return s.startNodeLocked(ctx, profile, cfg)
}

func (s *Server) canStart() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.initialized = true
	if s.runtimeClient != nil {
		return errNativeLifecycle
	}
	if s.stopped {
		return errServerStopped
	}
	if s.disconnecting != 0 {
		return context.Canceled
	}
	if s.storageErr != nil {
		return s.storageErr
	}
	if s.ActiveNode != nil {
		return errSessionRunning
	}
	return nil
}

func (s *Server) startNodeLocked(parent context.Context, profile Profile, cfg vpn.NodeConfig) error {
	if err := s.canStart(); err != nil {
		return err
	}
	profile = cloneProfile(profile)
	cfg.RelayAddrs = append([]string(nil), cfg.RelayAddrs...)
	cfg.IgnoredSubnets = append([]string(nil), cfg.IgnoredSubnets...)
	cfg.DataDir = s.dataDir
	s.mu.Lock()
	factory, networkOptions := s.tunFactory, copyNetworkOptions(s.networkOptions)
	observer := s.onRoutesChanged
	s.mu.Unlock()
	if networkOptions != nil {
		cfg.NetworkOptions = networkOptions
	}
	if observer != nil {
		configured := cfg.OnRoutesChanged
		cfg.OnRoutesChanged = func() {
			if configured != nil {
				configured()
			}
			observer()
		}
	}
	var cleanup func()
	if factory != nil && cfg.Mode == "endpoint" {
		tun, release, err := factory(cloneProfile(profile))
		cleanup = release
		if err != nil || tun == nil {
			if tun != nil {
				err = errors.Join(err, tun.Close())
			}
			if cleanup != nil {
				cleanup()
			}
			if err == nil {
				err = errors.New("native TUN factory returned no adapter")
			}
			return fmt.Errorf("create native TUN: %w", err)
		}
		cfg.CustomTun = tun
	}
	if cfg.Mode == "endpoint" && cfg.CustomTun == nil && (runtime.GOOS == "android" || runtime.GOOS == "ios") {
		if cleanup != nil {
			cleanup()
		}
		return errors.New("native VPN requires an attached TUN adapter")
	}
	ctx, cancel := context.WithCancel(parent)
	node := vpn.NewNode(cfg)
	s.mu.Lock()
	if s.stopped || s.disconnecting != 0 {
		cancel()
	} else {
		s.CancelNode = cancel
	}
	s.mu.Unlock()
	captureLogs()
	startErr := node.Start(ctx)
	if startErr == nil {
		startErr = ctx.Err()
	}
	if err := startErr; err != nil {
		cancel()
		err = errors.Join(err, node.Stop())
		s.mu.Lock()
		s.CancelNode = nil
		s.mu.Unlock()
		if cleanup != nil {
			cleanup()
		}
		return err
	}
	s.mu.Lock()
	s.ActiveNode = node
	s.CancelNode = cancel
	s.ActiveProfile = &profile
	s.ActivePeerID = node.Host.ID().String()
	s.UptimeStart = time.Now()
	s.nodeCleanup = cleanup
	s.resetSpeedsLocked()
	s.mu.Unlock()
	s.sessionWorkers.Add(1)
	go func() {
		defer s.sessionWorkers.Done()
		s.sampleSpeeds(ctx)
	}()
	return nil
}

func (s *Server) Disconnect() error {
	s.mu.Lock()
	s.disconnecting++
	cancel := s.CancelNode
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	s.transitionMu.Lock()
	defer func() {
		s.mu.Lock()
		s.disconnecting--
		s.mu.Unlock()
		s.transitionMu.Unlock()
	}()
	if s.delegated() {
		return errNativeLifecycle
	}
	return s.disconnectLocked()
}

func (s *Server) disconnectLocked() error {
	s.mu.Lock()
	node, cancel, cleanup := s.ActiveNode, s.CancelNode, s.nodeCleanup
	s.ActiveNode, s.ActiveProfile, s.CancelNode = nil, nil, nil
	s.ActivePeerID, s.nodeCleanup, s.UptimeStart = "", nil, time.Time{}
	s.resetSpeedsLocked()
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	var err error
	if node != nil {
		err = node.Stop()
	}
	s.sessionWorkers.Wait()
	if cleanup != nil {
		cleanup()
	}
	return err
}

func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.delegated() {
		http.Error(w, errNativeLifecycle.Error(), http.StatusConflict)
		return
	}
	var req struct {
		ProfileID string `json:"profile_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.ConnectProfile(context.Background(), req.ProfileID); err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, errProfileNotFound) {
			status = http.StatusNotFound
		}
		if errors.Is(err, errSessionRunning) || errors.Is(err, errServerStopped) || errors.Is(err, errNativeLifecycle) {
			status = http.StatusConflict
		}
		http.Error(w, err.Error(), status)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]bool{"success": true})
}

func (s *Server) handleDisconnect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.delegated() {
		http.Error(w, errNativeLifecycle.Error(), http.StatusConflict)
		return
	}
	if err := s.Disconnect(); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]bool{"success": true})
}
