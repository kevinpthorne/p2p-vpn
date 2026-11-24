package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
)

type routeSelection struct {
	ProfileID      string    `json:"profile_id"`
	IgnoredSubnets *[]string `json:"ignored_subnets"`
	AcceptExitNode *bool     `json:"accept_exit_node"`
}

func (s *Server) handleRoutesSelect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req routeSelection
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := decoder.Decode(new(interface{})); err != io.EOF {
		http.Error(w, "Expected one route selection object", http.StatusBadRequest)
		return
	}
	if req.ProfileID == "" || req.IgnoredSubnets == nil || req.AcceptExitNode == nil {
		http.Error(w, "profile_id, ignored_subnets and accept_exit_node are required", http.StatusBadRequest)
		return
	}
	ignored, err := canonicalProfileCIDRs(*req.IgnoredSubnets)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.transitionMu.Lock()
	defer s.transitionMu.Unlock()
	list, err := s.loadProfiles()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	index := -1
	for i := range list.Profiles {
		if list.Profiles[i].ID == req.ProfileID {
			index = i
			break
		}
	}
	if index == -1 {
		http.Error(w, "Profile not found", http.StatusNotFound)
		return
	}
	if s.delegated() {
		if err := s.selectDelegatedRoutes(r.Context(), list, index, ignored, *req.AcceptExitNode); err != nil {
			code := http.StatusInternalServerError
			if errors.Is(err, errRuntimeUnavailable) {
				code = http.StatusServiceUnavailable
			}
			http.Error(w, err.Error(), code)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]bool{"success": true})
		return
	}
	s.mu.Lock()
	node := s.ActiveNode
	var previous Profile
	if s.ActiveProfile != nil {
		previous = cloneProfile(*s.ActiveProfile)
	}
	s.mu.Unlock()
	live := node != nil && previous.ID == req.ProfileID
	if live {
		if err := node.ApplyRouteFilter(ignored, *req.AcceptExitNode); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	}
	list.Profiles[index].IgnoredSubnets = append([]string{}, ignored...)
	list.Profiles[index].AcceptExitNode = *req.AcceptExitNode
	if err := s.saveProfiles(list); err != nil {
		if live {
			if rollbackErr := node.ApplyRouteFilter(previous.IgnoredSubnets, previous.AcceptExitNode); rollbackErr != nil {
				err = errors.Join(err, fmt.Errorf("restore live route policy: %w", rollbackErr))
			}
		}
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if live {
		previous.IgnoredSubnets = append([]string{}, ignored...)
		previous.AcceptExitNode = *req.AcceptExitNode
		s.mu.Lock()
		s.ActiveProfile = &previous
		s.mu.Unlock()
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]bool{"success": true})
}
