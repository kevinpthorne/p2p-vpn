//go:build !linux || android

package vpn

func probeIPv4Forwarding() (enabled, supported bool, err error) {
	return false, false, nil
}
