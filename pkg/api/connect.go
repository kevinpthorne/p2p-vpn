package api

import (
	"context"
	"encoding/json"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/kevinpthorne/p2p-vpn/pkg/vpn"
)

func handleConnect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	ApiVPNMutex.Lock()
	defer ApiVPNMutex.Unlock()

	if ApiVPNCancel != nil {
		http.Error(w, "VPN is already running", http.StatusBadRequest)
		return
	}

	var req struct {
		ProfileID string `json:"profile_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	list, err := loadProfiles()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	var target *Profile
	for i := range list.Profiles {
		if list.Profiles[i].ID == req.ProfileID {
			target = &list.Profiles[i]
			break
		}
	}

	if target == nil {
		http.Error(w, "Profile not found", http.StatusNotFound)
		return
	}

	// Trigger VPN Thread launch
	ApiVPNContext, ApiVPNCancel = context.WithCancel(context.Background())
	ApiActiveProfile = new(Profile)
	*ApiActiveProfile = *target
	ApiVPNUptimeStart = time.Now()
	ApiActiveIP = target.TunIP
	ApiActiveCluster = target.ClusterID
	ApiActiveMode = target.Mode

	// Zero traffic counters
	atomic.StoreUint64(&vpn.TotalRxBytes, 0)
	atomic.StoreUint64(&vpn.TotalTxBytes, 0)

	// Launch VPN in background routine
	go runVPNDaemon(ApiVPNContext, target)

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]bool{"success": true})
}

func handleDisconnect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	ApiVPNMutex.Lock()
	defer ApiVPNMutex.Unlock()

	if ApiVPNCancel == nil {
		http.Error(w, "VPN is not running", http.StatusBadRequest)
		return
	}

	// Trigger cancellation
	ApiVPNCancel()
	ApiVPNCancel = nil
	ApiVPNContext = nil
	ApiActiveProfile = nil
	ApiActiveIP = ""
	ApiActiveCluster = ""
	ApiActiveMode = ""
	ApiActivePeerID = ""

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]bool{"success": true})
}
