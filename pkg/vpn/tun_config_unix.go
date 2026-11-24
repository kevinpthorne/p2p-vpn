//go:build (linux && !android) || (darwin && !ios)

package vpn

import "github.com/songgao/water"

func realTunConfig(ipCIDR string) water.Config {
	return water.Config{DeviceType: water.TUN}
}
