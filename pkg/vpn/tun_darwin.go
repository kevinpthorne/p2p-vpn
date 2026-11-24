//go:build darwin && !ios

package vpn

import (
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"syscall"
)

func (r *RealTun) setHostNetworkOptions(options *HostNetworkOptions) error {
	r.lifecycleMu.Lock()
	defer r.lifecycleMu.Unlock()
	if r.closed {
		return io.ErrClosedPipe
	}
	if r.closeUnderlay != nil {
		return fmt.Errorf("TUN underlay is already configured")
	}
	r.networkOptions = options
	return nil
}

func (r *RealTun) Configure(ipCIDR string) error {
	return r.configureDarwin(ipCIDR, readDarwinScopedDefaults, desktopCommand)
}

func (r *RealTun) configureDarwin(ipCIDR string, read func(int) ([]darwinScopedDefaultRoute, error), command func(string, ...string) ([]byte, error)) error {
	r.lifecycleMu.Lock()
	defer r.lifecycleMu.Unlock()
	if r.closed {
		return io.ErrClosedPipe
	}
	ip, ipNet, err := net.ParseCIDR(ipCIDR)
	if err != nil || ip.To4() == nil {
		return fmt.Errorf("invalid IPv4 CIDR %q", ipCIDR)
	}
	if r.closeUnderlay != nil {
		return fmt.Errorf("TUN is already configured; close it before configuring again")
	}
	options := r.networkOptions
	if options == nil {
		// Direct NewRealTun callers still acquire protection before any routes.
		// Node supplies its pre-discovered result so sockets and TUN agree.
		options, err = DiscoverHostNetworkOptions()
		if err != nil {
			return fmt.Errorf("discover TUN underlay: %w", err)
		}
	}
	if options.underlay == nil || !usableHostUnderlay(*options.underlay) || !options.underlay.gateway.Is4() {
		return fmt.Errorf("Darwin TUN requires a discovered physical IPv4 gateway")
	}
	underlay := &darwinScopedDefault{selected: *options.underlay, read: read, command: command}
	r.closeUnderlay = underlay.close
	if err := underlay.acquire(); err != nil {
		return fmt.Errorf("protect TUN underlay: %w", err)
	}
	if _, err := command("ifconfig", r.Name(), ip.String(), ip.String(), "netmask", net.IP(ipNet.Mask).String(), "up"); err != nil {
		return fmt.Errorf("configure TUN: %w", err)
	}
	return r.AddRoute(ipNet.String())
}

func (r *RealTun) prepareRoute(cidr string) (desktopRoute, error) {
	device, err := net.InterfaceByName(r.Name())
	if err != nil {
		return desktopRoute{}, err
	}
	return desktopRoute{cidr: cidr, device: device.Name, gateway: fmt.Sprintf("link#%d", device.Index)}, nil
}

// Darwin netstat abbreviates IPv4 destinations (e.g. 10/8 or 128.0/1).
func darwinDestination(value string) (string, error) {
	if value == "default" {
		return "0.0.0.0/0", nil
	}
	address, bits, hasBits := strings.Cut(value, "/")
	if !hasBits {
		bits = "32"
	}
	parts := strings.Split(address, ".")
	if len(parts) > 4 {
		return "", fmt.Errorf("invalid route destination %q", value)
	}
	for len(parts) < 4 {
		parts = append(parts, "0")
	}
	_, network, err := net.ParseCIDR(strings.Join(parts, ".") + "/" + bits)
	if err != nil {
		return "", err
	}
	return network.String(), nil
}

func parseDarwinRoutes(output []byte, cidr string) ([]desktopRoute, error) {
	var found []desktopRoute
	deviceColumn := -1
	for _, line := range strings.Split(string(output), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if fields[0] == "Destination" {
			for i, field := range fields {
				if field == "Netif" {
					deviceColumn = i
				}
			}
			continue
		}
		if deviceColumn < 0 {
			continue
		}
		if len(fields) <= deviceColumn || len(fields) < 3 {
			return nil, fmt.Errorf("malformed netstat route row %q", line)
		}
		destination, err := darwinDestination(fields[0])
		if err != nil {
			return nil, fmt.Errorf("parse netstat route: %w", err)
		}
		if destination == cidr {
			device, gateway := fields[deviceColumn], fields[1]
			// netstat renders AF_LINK gateways as either link#N or the
			// interface name. Keep the kernel interface index as identity.
			if gateway == device {
				iface, err := net.InterfaceByName(device)
				if err != nil {
					return nil, fmt.Errorf("resolve route gateway interface %q: %w", device, err)
				}
				gateway = fmt.Sprintf("link#%d", iface.Index)
			}
			found = append(found, desktopRoute{cidr: destination, device: device, gateway: gateway})
		}
	}
	if deviceColumn < 0 {
		return nil, fmt.Errorf("netstat route output has no Destination/Netif header")
	}
	return found, nil
}

func (r *RealTun) findRoutes(cidr string) ([]desktopRoute, error) {
	output, err := desktopCommand("netstat", "-rn", "-f", "inet")
	if err != nil {
		return nil, err
	}
	return parseDarwinRoutes(output, cidr)
}

func (r *RealTun) installRoute(route desktopRoute) error {
	_, err := desktopCommand("route", "-n", "add", "-net", route.cidr, "-interface", route.device)
	return err
}

func (r *RealTun) removeRoute(route desktopRoute) error {
	// Scope deletion by interface as well as prefix. Never use a bare destination
	// delete, which could remove the physical default or another owner's route.
	_, err := desktopCommand("route", "-n", "delete", "-net", route.cidr, "-interface", route.device)
	return err
}

// darwinScopedDefaultRoute retains kernel identity rather than netstat's
// abbreviated flags. Only a route we installed and subsequently observed may be
// deleted, and then only while its scope, gateway, flags and metric still match.
type darwinScopedDefaultRoute struct {
	index   int
	gateway netip.Addr
	flags   int
	metric  uint32
}

func readDarwinScopedDefaults(index int) ([]darwinScopedDefaultRoute, error) {
	rib, err := syscall.RouteRIB(syscall.NET_RT_DUMP, 0)
	if err != nil {
		return nil, err
	}
	messages, err := syscall.ParseRoutingMessage(rib)
	if err != nil {
		return nil, err
	}
	return parseDarwinScopedDefaults(messages, index)
}

func parseDarwinScopedDefaults(messages []syscall.RoutingMessage, index int) ([]darwinScopedDefaultRoute, error) {
	var found []darwinScopedDefaultRoute
	for _, message := range messages {
		route, ok := message.(*syscall.RouteMessage)
		if !ok || int(route.Header.Index) != index || route.Header.Flags&syscall.RTF_IFSCOPE == 0 {
			continue
		}
		addrs, err := syscall.ParseRoutingSockaddr(route)
		if err != nil {
			return nil, fmt.Errorf("decode scoped default: %w", err)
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
		var gateway netip.Addr
		if gw, ok := addrs[syscall.RTAX_GATEWAY].(*syscall.SockaddrInet4); ok {
			gateway = netip.AddrFrom4(gw.Addr)
		}
		found = append(found, darwinScopedDefaultRoute{
			index: index, gateway: gateway, flags: int(route.Header.Flags), metric: route.Header.Rmx.Hopcount,
		})
	}
	return found, nil
}

type darwinScopedDefault struct {
	selected  hostUnderlay
	read      func(int) ([]darwinScopedDefaultRoute, error)
	command   func(string, ...string) ([]byte, error)
	installed bool
	owned     *darwinScopedDefaultRoute
}

func (s *darwinScopedDefault) matches(route darwinScopedDefaultRoute) bool {
	const required = syscall.RTF_UP | syscall.RTF_GATEWAY | syscall.RTF_IFSCOPE
	const rejected = syscall.RTF_REJECT | syscall.RTF_BLACKHOLE | syscall.RTF_HOST
	return route.index == s.selected.iface.Index && route.gateway == s.selected.gateway &&
		route.flags&required == required && route.flags&rejected == 0
}

func (s *darwinScopedDefault) acquire() error {
	found, err := s.read(s.selected.iface.Index)
	if err != nil {
		return fmt.Errorf("inspect scoped default on %s: %w", s.selected.iface.Name, err)
	}
	if len(found) != 0 {
		if len(found) == 1 && s.matches(found[0]) {
			return nil // Identical foreign scope is usable, but never ours to delete.
		}
		return fmt.Errorf("conflicting scoped default on %s; refusing to replace it", s.selected.iface.Name)
	}
	iface, err := net.InterfaceByName(s.selected.iface.Name)
	if err != nil || iface.Index != s.selected.iface.Index {
		return fmt.Errorf("selected underlay interface %s (index %d) is no longer available", s.selected.iface.Name, s.selected.iface.Index)
	}
	if _, err := s.command("route", "-n", "add", "-inet", "default", s.selected.gateway.String(), "-ifscope", s.selected.iface.Name); err != nil {
		return fmt.Errorf("install scoped default on %s: %w", s.selected.iface.Name, err)
	}
	s.installed = true
	found, err = s.read(s.selected.iface.Index)
	if err != nil {
		return fmt.Errorf("verify installed scoped default on %s: %w", s.selected.iface.Name, err)
	}
	if len(found) != 1 || !s.matches(found[0]) {
		return fmt.Errorf("installed scoped default on %s changed before ownership could be verified", s.selected.iface.Name)
	}
	s.owned = &found[0]
	return nil
}

func (s *darwinScopedDefault) close() error {
	if !s.installed {
		return nil
	}
	found, err := s.read(s.selected.iface.Index)
	if err != nil {
		return fmt.Errorf("inspect owned scoped default on %s: %w", s.selected.iface.Name, err)
	}
	if len(found) == 0 {
		s.installed = false
		return nil
	}
	if s.owned == nil || len(found) != 1 || found[0] != *s.owned {
		return fmt.Errorf("owned scoped default on %s changed or could not be verified; refusing to delete a foreign route", s.selected.iface.Name)
	}
	iface, err := net.InterfaceByName(s.selected.iface.Name)
	if err != nil || iface.Index != s.owned.index {
		return fmt.Errorf("owned scoped default interface %s changed; refusing to delete a foreign route", s.selected.iface.Name)
	}
	if _, err := s.command("route", "-n", "delete", "-inet", "default", s.owned.gateway.String(), "-ifscope", s.selected.iface.Name); err != nil {
		return fmt.Errorf("remove owned scoped default on %s: %w", s.selected.iface.Name, err)
	}
	s.installed = false
	return nil
}
