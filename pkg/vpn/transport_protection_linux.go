//go:build linux && !android

package vpn

import (
	"fmt"
	"net"
	"net/netip"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func discoverHostUnderlays() ([]hostUnderlay, error) {
	routes, err := netlink.RouteListFiltered(netlink.FAMILY_V4, &netlink.Route{Table: unix.RT_TABLE_UNSPEC}, netlink.RT_FILTER_TABLE)
	if err != nil {
		return nil, err
	}
	var candidates []hostUnderlay
	for _, route := range routes {
		if route.Dst != nil {
			ones, bits := route.Dst.Mask.Size()
			if ones != 0 || bits != 32 {
				continue
			}
		}
		if route.Type != unix.RTN_UNICAST || route.Flags&(unix.RTNH_F_DEAD|unix.RTNH_F_LINKDOWN) != 0 {
			continue
		}
		if len(route.MultiPath) == 0 {
			candidate, err := linuxHostUnderlay(route.LinkIndex, route.Gw, route.Priority)
			if err != nil {
				return nil, err
			}
			candidates = append(candidates, candidate)
			continue
		}
		for _, hop := range route.MultiPath {
			if hop.Flags&(unix.RTNH_F_DEAD|unix.RTNH_F_LINKDOWN) != 0 {
				continue
			}
			candidate, err := linuxHostUnderlay(hop.LinkIndex, hop.Gw, route.Priority)
			if err != nil {
				return nil, err
			}
			candidates = append(candidates, candidate)
		}
	}
	return candidates, nil
}

func linuxHostUnderlay(index int, gateway net.IP, metric int) (hostUnderlay, error) {
	iface, err := net.InterfaceByIndex(index)
	if err != nil {
		return hostUnderlay{}, fmt.Errorf("read default interface %d: %w", index, err)
	}
	link, err := netlink.LinkByIndex(index)
	if err != nil {
		return hostUnderlay{}, fmt.Errorf("read default link %d: %w", index, err)
	}
	ipv4, err := interfaceIPv4(iface)
	if err != nil {
		return hostUnderlay{}, err
	}
	var tunnel bool
	switch link.Type() {
	case "tuntap", "tun", "wireguard", "ipip", "ip6tnl", "sit", "gre", "gretap", "ip6gre", "ip6gretap", "vti", "vti6", "vxlan", "geneve", "xfrm":
		tunnel = true
	}
	gw, _ := netip.AddrFromSlice(gateway.To4())
	return hostUnderlay{iface: *iface, gateway: gw, metric: uint64(metric), ipv4: ipv4, tunnel: tunnel}, nil
}

func bindHostSocket(fd uintptr, _ string, selected hostUnderlay) error {
	return unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, selected.iface.Name)
}
