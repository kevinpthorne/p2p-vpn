//go:build !linux || android

package vpn

import (
	"fmt"
	"net/netip"
)

const masqueradeSupported = false

func installNodeMasquerade(_ string, _ []netip.Prefix) (*masquerade, error) {
	return nil, fmt.Errorf("masquerade requires native Linux (not Android); disable masquerade on this platform")
}
