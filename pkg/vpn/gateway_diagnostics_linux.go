//go:build linux && !android

package vpn

import (
	"fmt"
	"os"
	"strings"
)

func probeIPv4Forwarding() (enabled, supported bool, err error) {
	return readIPv4Forwarding(os.ReadFile)
}

func readIPv4Forwarding(readFile func(string) ([]byte, error)) (enabled, supported bool, err error) {
	data, err := readFile("/proc/sys/net/ipv4/ip_forward")
	if err != nil {
		return false, true, err
	}
	switch strings.TrimSpace(string(data)) {
	case "0":
		return false, true, nil
	case "1":
		return true, true, nil
	default:
		return false, true, fmt.Errorf("unexpected net.ipv4.ip_forward value %q", strings.TrimSpace(string(data)))
	}
}
