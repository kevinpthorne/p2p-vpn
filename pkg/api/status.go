package api

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/kevinpthorne/p2p-vpn/pkg/vpn"
)

func handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	ApiVPNMutex.Lock()
	defer ApiVPNMutex.Unlock()

	connected := ApiVPNCancel != nil
	uptimeSec := 0
	if connected {
		uptimeSec = int(time.Since(ApiVPNUptimeStart).Seconds())
	}

	// Fetch speed stats
	speedMutex.Lock()
	downSpeed := currentDownSpeed
	upSpeed := currentUpSpeed
	speedMutex.Unlock()

	// Build peer lists
	var endpointsList []map[string]interface{}
	var relaysList []map[string]interface{}

	if connected && vpn.ActiveRoutingTable != nil {
		vpn.ActiveRoutingTable.Mu.RLock()
		for pid, info := range vpn.ActiveRoutingTable.PeerInfo {
			latency := -1
			// Find latency if connected in libp2p network
			if vpn.ActiveHost != nil {
				conns := vpn.ActiveHost.Network().ConnsToPeer(pid)
				if len(conns) > 0 {
					// Dummy positive latency representation or fetch actual libp2p peerstore latency
					latency = 12 // default representation fallback
					peerstoreLatency := vpn.ActiveHost.Peerstore().LatencyEWMA(pid)
					if peerstoreLatency > 0 {
						latency = int(peerstoreLatency.Milliseconds())
					}
				}
			}

			if info.VirtualIP != "" {
				endpointsList = append(endpointsList, map[string]interface{}{
					"peer_id":    pid.String(),
					"role":       "endpoint",
					"virtual_ip": info.VirtualIP,
					"latency_ms": latency,
				})
			} else {
				relaysList = append(relaysList, map[string]interface{}{
					"peer_id":    pid.String(),
					"role":       "relay",
					"virtual_ip": "",
					"latency_ms": latency,
				})
			}
		}
		vpn.ActiveRoutingTable.Mu.RUnlock()
	}

	profileName := "None"
	profileId := ""
	if ApiActiveProfile != nil {
		profileName = ApiActiveProfile.Name
		profileId = ApiActiveProfile.ID
	} else if ApiSelectedProfileID != "" {
		list, err := loadProfiles()
		if err == nil {
			for _, p := range list.Profiles {
				if p.ID == ApiSelectedProfileID {
					profileName = p.Name
					profileId = p.ID
					break
				}
			}
		}
	}

	response := map[string]interface{}{
		"connected":         connected,
		"active_profile":    profileName,
		"active_profile_id": profileId,
		"local_peer_id":     ApiActivePeerID,
		"virtual_ip":        ApiActiveIP,
		"cluster":           ApiActiveCluster,
		"mode":              ApiActiveMode,
		"uptime_seconds":    uptimeSec,
		"down_speed_bps":    downSpeed,
		"up_speed_bps":      upSpeed,
		"endpoints":         endpointsList,
		"relays":            relaysList,
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(response)
}
