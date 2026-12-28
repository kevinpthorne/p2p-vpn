//go:build integration

package frrcilium

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

type gatewaySnapshot struct {
	UID          string `json:"uid"`
	VPNContainer string `json:"vpn_container"`
	VPNRestarts  int    `json:"vpn_restarts"`
	FRRRestarts  int    `json:"frr_restarts"`
	Ready        bool   `json:"ready"`
	TUNIndex     int    `json:"tun_index"`
	OverlayIndex int    `json:"overlay_index"`
}

func (l *lab) gatewaySnapshot(c *cluster) (gatewaySnapshot, error) {
	var state gatewaySnapshot
	raw, err := l.try(10*time.Second, nil, "kubectl", l.kubeargs(c, "-n", namespace, "get", "pod", "p2p-vpn-0", "-o", "json")...)
	if err != nil {
		return state, err
	}
	var pod struct {
		Metadata struct{ UID string }
		Status   struct {
			Conditions []struct {
				Type, Status string
			}
			ContainerStatuses []struct {
				Name, ContainerID string
				RestartCount      int
			}
		}
	}
	if err := json.Unmarshal(raw, &pod); err != nil {
		return state, err
	}
	state.UID = pod.Metadata.UID
	for _, condition := range pod.Status.Conditions {
		if condition.Type == "Ready" && condition.Status == "True" {
			state.Ready = true
		}
	}
	for _, container := range pod.Status.ContainerStatuses {
		switch container.Name {
		case "p2p-vpn":
			state.VPNContainer = strings.TrimPrefix(container.ContainerID, "containerd://")
			state.VPNRestarts = container.RestartCount
		case "frr":
			state.FRRRestarts = container.RestartCount
		}
	}
	raw, err = l.try(10*time.Second, nil, "docker", "exec", c.node, "ip", "-j", "link", "show")
	if err != nil {
		return state, err
	}
	var links []struct {
		IfName  string `json:"ifname"`
		IfIndex int    `json:"ifindex"`
	}
	if err := json.Unmarshal(raw, &links); err != nil {
		return state, err
	}
	for _, link := range links {
		switch link.IfName {
		case "tun0":
			state.TUNIndex = link.IfIndex
		case "pv-vxlan42":
			state.OverlayIndex = link.IfIndex
		}
	}
	return state, nil
}

func (l *lab) gatewayRestarts(c *cluster) {
	before, err := l.gatewaySnapshot(c)
	if err != nil || !before.Ready || before.VPNContainer == "" || before.TUNIndex == 0 || before.OverlayIndex == 0 {
		l.t.Fatalf("gateway restart precondition: %+v (%v)", before, err)
	}
	// Stop only the real VPN container through the owned node's runtime. FRR
	// must detect a new TUN generation and recreate its dependent overlay.
	l.run(25*time.Second, nil, "docker", "exec", c.node, "crictl", "stop", "--timeout=10", before.VPNContainer)
	var afterVPN gatewaySnapshot
	l.poll("VPN-only restart rebuilds owned overlay", 2*time.Minute, func() (bool, string) {
		state, err := l.gatewaySnapshot(c)
		afterVPN = state
		return err == nil && state.Ready && state.UID == before.UID && state.VPNRestarts > before.VPNRestarts && state.FRRRestarts > before.FRRRestarts && state.TUNIndex != 0 && state.TUNIndex != before.TUNIndex && state.OverlayIndex != 0 && state.OverlayIndex != before.OverlayIndex, fmt.Sprintf("%+v (%v)", state, err)
	})
	l.assertRecoveredGatewayTraffic()
	// A replacement Pod has a different UID. It can only start if the old
	// wrapper removed its host-network resources instead of leaving aliases or
	// loopback addresses that the new owner must refuse to adopt.
	l.kube(c, "-n", namespace, "delete", "pod", "p2p-vpn-0", "--wait=true", "--timeout=60s")
	var afterPod gatewaySnapshot
	l.poll("replacement Pod cleans and recreates owned local network", 2*time.Minute, func() (bool, string) {
		state, err := l.gatewaySnapshot(c)
		afterPod = state
		return err == nil && state.Ready && state.UID != "" && state.UID != before.UID && state.TUNIndex != 0 && state.TUNIndex != afterVPN.TUNIndex && state.OverlayIndex != 0 && state.OverlayIndex != afterVPN.OverlayIndex, fmt.Sprintf("%+v (%v)", state, err)
	})
	l.assertRecoveredGatewayTraffic()
	l.save(c.side+"-managed-network-restarts.json", mustJSON(l.t, object{"before": before, "after_vpn_restart": afterVPN, "after_pod_replacement": afterPod}))
}

func (l *lab) assertRecoveredGatewayTraffic() {
	for i, local := range l.clusters {
		remote := l.clusters[1-i]
		l.waitBGP(local)
		l.waitRoutes(local, remote)
		l.ping(local, remote)
		l.probe(local, remote, "http")
		l.probe(local, remote, "udp")
		l.assertNoAdvertisements(local)
	}
}
