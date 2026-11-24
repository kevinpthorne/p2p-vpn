//go:build android || ios || (!linux && !darwin && !windows)

package vpn

import (
	"fmt"
)

func NewRealTun(ipCIDR string) (TunInterface, error) {
	return nil, fmt.Errorf("custom TUN required on this platform")
}
