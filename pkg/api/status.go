package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"time"

	"github.com/kevinpthorne/p2p-vpn/pkg/vpn"
)

// Status is shared by HTTP and native callers. It does not acquire transitionMu:
// native route callbacks may read status during a serialized policy transition.
func (s *Server) Status() (map[string]interface{}, error) {
	return s.statusContext(context.Background())
}

func (s *Server) statusContext(ctx context.Context) (map[string]interface{}, error) {
	if s.delegated() {
		return s.delegatedStatus(ctx)
	}
	return s.localStatus()
}

func (s *Server) localStatus() (map[string]interface{}, error) {
	s.mu.Lock()
	node, peerID, started, selected := s.ActiveNode, s.ActivePeerID, s.UptimeStart, s.SelectedProfileID
	var profile Profile
	if s.ActiveProfile != nil {
		profile = cloneProfile(*s.ActiveProfile)
	}
	downSpeed, upSpeed := s.currentDownSpeed, s.currentUpSpeed
	s.mu.Unlock()
	connected := node != nil
	if !connected && selected != "" {
		list, err := s.loadProfiles()
		if err != nil {
			return nil, err
		}
		for _, saved := range list.Profiles {
			if saved.ID == selected {
				profile = cloneProfile(saved)
				break
			}
		}
	}
	endpoints := make([]map[string]interface{}, 0)
	relays := make([]map[string]interface{}, 0)
	warnings := make([]vpn.GatewayWarning, 0)
	if connected {
		warnings = node.GatewayWarnings()
	}
	if connected && node.RoutingTable != nil {
		node.RoutingTable.Mu.RLock()
		for pid, info := range node.RoutingTable.PeerInfo {
			latency := -1
			if node.Host != nil {
				measured := node.Host.Peerstore().LatencyEWMA(pid)
				if measured > 0 {
					latency = int(measured.Milliseconds())
				}
			}
			connectivity := node.PeerConnectivity(pid)
			entry := map[string]interface{}{
				"peer_id": pid.String(), "virtual_ip": info.VirtualIP,
				"latency_ms":         latency,
				"advertised_subnets": append([]string{}, info.Subnets...),
				"accepted_subnets":   append([]string{}, info.AcceptedSubnets...),
				"connection_type":    connectivity.ConnectionType,
				"hole_punch":         connectivity.HolePunch,
			}
			if info.VirtualIP != "" {
				entry["role"] = "endpoint"
				endpoints = append(endpoints, entry)
			} else {
				entry["role"] = "relay"
				relays = append(relays, entry)
			}
		}
		node.RoutingTable.Mu.RUnlock()
	}
	for _, peers := range [][]map[string]interface{}{endpoints, relays} {
		sort.Slice(peers, func(i, j int) bool { return peers[i]["peer_id"].(string) < peers[j]["peer_id"].(string) })
	}
	uptime := 0
	if connected {
		uptime = int(time.Since(started).Seconds())
	}
	name := profile.Name
	if name == "" && profile.ID == "" {
		name = "None"
	}
	s.runtimeMu.Lock()
	session, revision := s.runtimeSession, s.runtimeRevision
	s.runtimeMu.Unlock()
	return map[string]interface{}{
		"connected": connected, "active_profile": name, "active_profile_id": profile.ID,
		"local_peer_id": peerID, "virtual_ip": profile.TunIP, "cluster": profile.ClusterID,
		"mode": profile.Mode, "uptime_seconds": uptime, "down_speed_bps": downSpeed,
		"up_speed_bps": upSpeed, "endpoints": endpoints, "relays": relays,
		"accept_exit_node": profile.AcceptExitNode, "ignored_subnets": append([]string{}, profile.IgnoredSubnets...),
		"masquerade": profile.Masquerade,
		"session_id": session, "profile_revision": revision,
		"warnings": warnings,
	}, nil
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	status, err := s.statusContext(r.Context())
	if err != nil {
		code := http.StatusInternalServerError
		if errors.Is(err, errRuntimeUnavailable) {
			code = http.StatusServiceUnavailable
		}
		http.Error(w, err.Error(), code)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(status)
}
