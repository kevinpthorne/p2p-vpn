package api

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/google/uuid"
)

func getProfilesFilePath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(home, ".config", "p2p-vpn")
	if err := os.MkdirAll(dir, 0755); err != nil {
		return "", err
	}
	return filepath.Join(dir, "profiles.json"), nil
}

func loadProfiles() (ProfileList, error) {
	path, err := getProfilesFilePath()
	if err != nil {
		return ProfileList{}, err
	}
	if _, err := os.Stat(path); os.IsNotExist(err) {
		return ProfileList{Profiles: []Profile{}}, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return ProfileList{}, err
	}
	var list ProfileList
	if err := json.Unmarshal(data, &list); err != nil {
		return ProfileList{}, err
	}
	return list, nil
}

func saveProfiles(list ProfileList) error {
	path, err := getProfilesFilePath()
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0644)
}

func handleProfiles(w http.ResponseWriter, r *http.Request) {
	list, err := loadProfiles()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	switch r.Method {
	case http.MethodGet:
		// Default selected profile if empty and there is one
		if ApiSelectedProfileID == "" && len(list.Profiles) > 0 {
			ApiSelectedProfileID = list.Profiles[0].ID
			ApiVPNMutex.Lock()
			if ApiVPNCancel == nil {
				ApiActiveProfile = new(Profile)
				*ApiActiveProfile = list.Profiles[0]
				ApiActiveIP = list.Profiles[0].TunIP
				ApiActiveCluster = list.Profiles[0].ClusterID
				ApiActiveMode = list.Profiles[0].Mode
			}
			ApiVPNMutex.Unlock()
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(list)

	case http.MethodPost:
		var p Profile
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		if p.ID == "" {
			p.ID = uuid.New().String()
			list.Profiles = append(list.Profiles, p)
		} else {
			found := false
			for i, existing := range list.Profiles {
				if existing.ID == p.ID {
					// Handle node signature content saving
					if p.NodeSigContent != "" && p.NodeSigContent != existing.NodeSigContent {
						// Write signature PEM file locally
						sigPath, err := writeSignatureFile(p.IdentityPath, p.NodeSigContent)
						if err == nil {
							p.NodeSigContent = strings.TrimSpace(p.NodeSigContent)
							p.NodeSigContent = sigPath // store signature file path
						}
					}
					list.Profiles[i] = p
					found = true
					break
				}
			}
			if !found {
				list.Profiles = append(list.Profiles, p)
			}
		}

		if err := saveProfiles(list); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"id": p.ID})

	case http.MethodDelete:
		id := r.URL.Query().Get("id")
		if id == "" {
			http.Error(w, "Missing id parameter", http.StatusBadRequest)
			return
		}

		updated := []Profile{}
		for _, p := range list.Profiles {
			if p.ID != id {
				updated = append(updated, p)
			}
		}
		list.Profiles = updated

		if err := saveProfiles(list); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]bool{"success": true})

	default:
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
	}
}

func handleProfilesActive(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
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

	ApiVPNMutex.Lock()
	if ApiVPNCancel == nil {
		ApiActiveProfile = new(Profile)
		*ApiActiveProfile = *target
		ApiActiveIP = target.TunIP
		ApiActiveCluster = target.ClusterID
		ApiActiveMode = target.Mode
	}
	ApiSelectedProfileID = req.ProfileID
	ApiVPNMutex.Unlock()

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]bool{"success": true})
}

type Profile struct {
	ID                         string   `json:"id"`
	Name                       string   `json:"name"`
	Mode                       string   `json:"mode"` // "endpoint" or "relay"
	ClusterID                  string   `json:"cluster_id"`
	Port                       int      `json:"port"`
	DryRun                     bool     `json:"dry_run"`
	TunIP                      string   `json:"tun_ip"`
	Advertise                  string   `json:"advertise"`
	DataKey                    string   `json:"data_key"`
	IdentityPath               string   `json:"identity_path"`
	CaKeyPath                  string   `json:"ca_key_path"`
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
