//go:build darwin && !ios

package vpn

import (
	"fmt"
	"net"
	"net/netip"
	"syscall"

	"golang.org/x/sys/unix"
)

func discoverHostUnderlays() ([]hostUnderlay, error) {
	// The route socket header retains rmx_hopcount, Darwin's route metric;
	// x/net/route currently exposes only the MTU from those metrics.
	rib, err := syscall.RouteRIB(syscall.NET_RT_DUMP, 0)
	if err != nil {
		return nil, err
	}
	messages, err := syscall.ParseRoutingMessage(rib)
	if err != nil {
		return nil, err
	}
	var candidates []hostUnderlay
	for _, message := range messages {
		route, ok := message.(*syscall.RouteMessage)
		if !ok || route.Header.Flags&syscall.RTF_UP == 0 ||
			route.Header.Flags&(syscall.RTF_REJECT|syscall.RTF_BLACKHOLE|syscall.RTF_HOST) != 0 {
			continue
		}
		addrs, err := syscall.ParseRoutingSockaddr(route)
		if err != nil {
			return nil, fmt.Errorf("decode default route: %w", err)
		}
		dst, ok := addrs[syscall.RTAX_DST].(*syscall.SockaddrInet4)
		if !ok || dst.Addr != [4]byte{} {
			continue
		}
		if mask := addrs[syscall.RTAX_NETMASK]; mask != nil {
			v4mask, ok := mask.(*syscall.SockaddrInet4)
			if !ok || v4mask.Addr != [4]byte{} {
				continue
			}
		}
		iface, err := net.InterfaceByIndex(int(route.Header.Index))
		if err != nil {
			return nil, fmt.Errorf("read default interface %d: %w", route.Header.Index, err)
		}
		ipv4, err := interfaceIPv4(iface)
		if err != nil {
			return nil, err
		}
		var gateway netip.Addr
		if gw, ok := addrs[syscall.RTAX_GATEWAY].(*syscall.SockaddrInet4); ok {
			gateway = netip.AddrFrom4(gw.Addr)
		}
		candidates = append(candidates, hostUnderlay{
			iface: *iface, gateway: gateway, metric: uint64(route.Header.Rmx.Hopcount), ipv4: ipv4,
		})
	}
	return candidates, nil
}

func bindHostSocket(fd uintptr, _ string, selected hostUnderlay) error {
	addr, err := unix.Getsockname(int(fd))
	if err != nil {
		return err
	}
	switch addr.(type) {
	case *unix.SockaddrInet4:
		return unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF, selected.iface.Index)
	case *unix.SockaddrInet6:
		return unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF, selected.iface.Index)
	default:
		return fmt.Errorf("unsupported socket family for underlay protection")
	}
}
