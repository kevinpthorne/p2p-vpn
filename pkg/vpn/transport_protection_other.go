//go:build android || ios || (!linux && !darwin && !windows)

package vpn

import "fmt"

func discoverHostUnderlays() ([]hostUnderlay, error) {
	return nil, fmt.Errorf("desktop underlay discovery is unavailable on this platform; native HostNetworkOptions required")
}

func bindHostSocket(_ uintptr, _ string, _ hostUnderlay) error {
	return fmt.Errorf("native socket protection required on this platform")
}
