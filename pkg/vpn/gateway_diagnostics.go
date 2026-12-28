package vpn

import (
	"fmt"
	"net/netip"
	"strings"
)

// GatewayWarning describes a local condition that can prevent advertised subnet traffic.
type GatewayWarning struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// GatewayWarnings reads current local gateway prerequisites without changing host settings.
// In particular, forwarding changes made by an administrator are visible without reconnecting.
func (d *Node) GatewayWarnings() []GatewayWarning {
	return gatewayWarnings(d.Config, probeIPv4Forwarding)
}

func gatewayWarnings(config NodeConfig, probe func() (enabled, supported bool, err error)) []GatewayWarning {
	warnings := []GatewayWarning{}
	if config.Mode != "endpoint" || config.Advertise == "" || config.DryRun || config.CustomTun != nil {
		return warnings
	}
	advertisesIPv4 := false
	for _, subnet := range strings.Split(config.Advertise, ",") {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(subnet))
		if err == nil && prefix.Addr().Is4() {
			advertisesIPv4 = true
			break
		}
	}
	if !advertisesIPv4 {
		return warnings
	}
	enabled, supported, err := probe()
	if err != nil {
		return append(warnings, GatewayWarning{
			Code:    "ipv4_forwarding_unknown",
			Message: fmt.Sprintf("Cannot check Linux IPv4 forwarding in this network namespace: %v. Routing IPv4 between the VPN and other interfaces requires net.ipv4.ip_forward here; virtual IP/host-local traffic and L2 bridging may still work. Check the setting in the VPN process's network namespace.", err),
		})
	}
	if supported && !enabled {
		warnings = append(warnings, GatewayWarning{
			Code:    "ipv4_forwarding_disabled",
			Message: "Linux IPv4 forwarding is disabled in the VPN process's network namespace (net.ipv4.ip_forward=0). Advertised subnets may be unreachable for routed transit. Check forwarding in this namespace and on its VPN interfaces; an L3 gateway normally needs net.ipv4.ip_forward=1. Virtual-IP access, VXLAN termination and L2 bridging can still work. No settings were changed.",
		})
	}
	return warnings
}
