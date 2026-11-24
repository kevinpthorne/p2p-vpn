//go:build linux && !android

package vpn

import (
	"errors"
	"fmt"
	"net"
	"syscall"

	"github.com/vishvananda/netlink"
)

func (r *RealTun) Configure(ipCIDR string) error {
	name := r.ifce.Name()
	link, err := netlink.LinkByName(name)
	if err != nil {
		return fmt.Errorf("find interface %s: %w", name, err)
	}
	addr, err := netlink.ParseAddr(ipCIDR)
	if err != nil {
		return fmt.Errorf("parse CIDR %s: %w", ipCIDR, err)
	}
	if err := netlink.AddrAdd(link, addr); err != nil {
		return fmt.Errorf("add IP address %s to %s: %w", ipCIDR, name, err)
	}
	if err := netlink.LinkSetUp(link); err != nil {
		return fmt.Errorf("set interface %s up: %w", name, err)
	}
	return nil
}

func linuxOwnedRoute(route desktopRoute) netlink.Route {
	_, dst, _ := net.ParseCIDR(route.cidr)
	var index int
	fmt.Sscanf(route.device, "%d", &index)
	return netlink.Route{
		LinkIndex: index, Dst: dst, Scope: netlink.SCOPE_LINK,
		Protocol: syscall.RTPROT_STATIC, Table: syscall.RT_TABLE_MAIN,
		Type: syscall.RTN_UNICAST,
	}
}

func linuxRouteRecord(route netlink.Route) desktopRoute {
	cidr := "0.0.0.0/0"
	if route.Dst != nil {
		cidr = route.Dst.String()
	}
	// Include stable attributes beyond destination/device so an externally
	// replaced route cannot be deleted using a stale ownership record.
	return desktopRoute{
		cidr: cidr, device: fmt.Sprint(route.LinkIndex), gateway: route.Gw.String(),
		metric: route.Priority,
		identity: fmt.Sprintf("%d/%d/%d/%d/%s/%v/%d/%d/%d", route.Table, route.Protocol,
			route.Scope, route.Type, route.Src, route.MultiPath, route.Tos, route.Flags, route.Realm),
	}
}

func (r *RealTun) prepareRoute(cidr string) (desktopRoute, error) {
	link, err := netlink.LinkByName(r.Name())
	if err != nil {
		return desktopRoute{}, fmt.Errorf("find interface %s: %w", r.Name(), err)
	}
	return linuxRouteRecord(linuxOwnedRoute(desktopRoute{cidr: cidr, device: fmt.Sprint(link.Attrs().Index)})), nil
}

func (r *RealTun) findRoutes(cidr string) ([]desktopRoute, error) {
	_, dst, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil, err
	}
	routes, err := netlink.RouteListFiltered(netlink.FAMILY_V4, &netlink.Route{Dst: dst}, netlink.RT_FILTER_DST)
	if err != nil {
		return nil, fmt.Errorf("query route %s: %w", cidr, err)
	}
	var found []desktopRoute
	for _, route := range routes {
		record := linuxRouteRecord(route)
		if record.cidr == cidr {
			found = append(found, record)
		}
	}
	return found, nil
}

func (r *RealTun) installRoute(route desktopRoute) error {
	native := linuxOwnedRoute(route)
	if err := netlink.RouteAdd(&native); err != nil {
		if errors.Is(err, syscall.EEXIST) {
			return fmt.Errorf("route %s already exists and is not newly owned: %w", route.cidr, err)
		}
		return err
	}
	return nil
}

func (r *RealTun) removeRoute(route desktopRoute) error {
	native := linuxOwnedRoute(route)
	if err := netlink.RouteDel(&native); err != nil {
		if errors.Is(err, syscall.ESRCH) || errors.Is(err, syscall.ENOENT) {
			return nil
		}
		return err
	}
	return nil
}
