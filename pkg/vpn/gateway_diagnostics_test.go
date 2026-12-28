package vpn

import (
	"errors"
	"testing"
)

func TestGatewayWarningsLiveForwardingState(t *testing.T) {
	config := NodeConfig{Mode: "endpoint", Advertise: "10.100.1.0/24"}
	enabled := false
	probe := func() (bool, bool, error) { return enabled, true, nil }
	warnings := gatewayWarnings(config, probe)
	if len(warnings) != 1 || warnings[0].Code != "ipv4_forwarding_disabled" {
		t.Fatalf("disabled gateway warnings = %#v", warnings)
	}
	enabled = true
	warnings = gatewayWarnings(config, probe)
	if warnings == nil || len(warnings) != 0 {
		t.Fatalf("enabled gateway warnings = %#v", warnings)
	}
}

func TestGatewayWarningsUnknownAndUnsupported(t *testing.T) {
	config := NodeConfig{Mode: "endpoint", Advertise: "0.0.0.0/0"}
	warnings := gatewayWarnings(config, func() (bool, bool, error) {
		return false, true, errors.New("permission denied")
	})
	if len(warnings) != 1 || warnings[0].Code != "ipv4_forwarding_unknown" {
		t.Fatalf("unreadable forwarding warnings = %#v", warnings)
	}
	warnings = gatewayWarnings(config, func() (bool, bool, error) { return false, false, nil })
	if warnings == nil || len(warnings) != 0 {
		t.Fatalf("unsupported platform warnings = %#v", warnings)
	}
}

func TestGatewayWarningsEligibility(t *testing.T) {
	for _, tc := range []struct {
		name   string
		config NodeConfig
		warn   bool
	}{
		{"gateway", NodeConfig{Mode: "endpoint", Advertise: "10.100.1.0/24"}, true},
		{"mixed", NodeConfig{Mode: "endpoint", Advertise: "invalid, ::/0, 10.100.1.0/24 "}, true},
		{"exit", NodeConfig{Mode: "endpoint", Advertise: "0.0.0.0/0"}, true},
		{"client", NodeConfig{Mode: "endpoint"}, false},
		{"relay", NodeConfig{Mode: "relay", Advertise: "10.100.1.0/24"}, false},
		{"invalid", NodeConfig{Mode: "endpoint", Advertise: "10.100.1.0/33, nonsense"}, false},
		{"ipv6", NodeConfig{Mode: "endpoint", Advertise: "::/0"}, false},
		{"dry run", NodeConfig{Mode: "endpoint", Advertise: "10.100.1.0/24", DryRun: true}, false},
		{"custom adapter", NodeConfig{Mode: "endpoint", Advertise: "10.100.1.0/24", CustomTun: NewMockTun("custom")}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			warnings := gatewayWarnings(tc.config, func() (bool, bool, error) {
				return false, true, nil
			})
			if warnings == nil {
				t.Fatal("warnings must encode as an array")
			}
			if tc.warn && (len(warnings) != 1 || warnings[0].Code != "ipv4_forwarding_disabled") {
				t.Fatalf("gateway warnings = %#v", warnings)
			}
			if !tc.warn && len(warnings) != 0 {
				t.Fatalf("ineligible warnings = %#v", warnings)
			}
		})
	}
}
