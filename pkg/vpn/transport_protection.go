package vpn

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"syscall"
)

// HostNetworkOptions supplies socket protection for the host and its resolver.
// Native runtimes may provide their own controls instead of desktop discovery.
// One instance pins one underlay for the lifetime of a connection; reconnect to
// select another underlay after a network change.
type HostNetworkOptions struct {
	SocketControl func(network, address string, c syscall.RawConn) error
	Resolver      *net.Resolver
	ValidateExit  func() error

	// ListenIP confines physical listeners to a reachable underlay address.
	// Native/custom protection may leave it empty.
	ListenIP string

	// UnderlayInterface is a diagnostic copy of the discovered interface.
	// Native/custom options may leave it nil; changing it cannot move sockets.
	UnderlayInterface *net.Interface

	// underlay is the immutable discovery result, not the mutable diagnostic
	// interface above. Desktop TUN setup must protect this same physical route.
	underlay *hostUnderlay
}

// hostUnderlay retains the default route and interface selected before any VPN
// capture routes are installed. Metric includes the interface metric where the
// operating system uses one (Windows).
type hostUnderlay struct {
	iface   net.Interface
	gateway netip.Addr
	metric  uint64
	ipv4    netip.Addr
	tunnel  bool
}

// DiscoverHostNetworkOptions selects the lowest-metric usable non-tunnel IPv4
// default, breaking metric ties by interface index. Discovery does not modify
// routes. Missing or unusable physical defaults are errors, not unsafe fallbacks.
func DiscoverHostNetworkOptions() (*HostNetworkOptions, error) {
	routes, err := discoverHostUnderlays()
	if err != nil {
		return nil, fmt.Errorf("discover protected underlay: %w", err)
	}
	selected, err := selectHostUnderlay(routes)
	if err != nil {
		return nil, err
	}
	control := hostSocketControl(selected, bindHostSocket)
	iface := selected.iface
	iface.HardwareAddr = append(net.HardwareAddr(nil), selected.iface.HardwareAddr...)
	return &HostNetworkOptions{
		SocketControl:     control,
		Resolver:          protectedHostResolver(control),
		UnderlayInterface: &iface,
		ListenIP:          selected.ipv4.String(),
		underlay:          &selected,
		ValidateExit: func() error {
			current, err := discoverHostUnderlays()
			if err != nil {
				return fmt.Errorf("validate protected underlay %s: %w", selected.iface.Name, err)
			}
			return validateHostUnderlay(selected, current)
		},
	}, nil
}

func protectedHostResolver(control func(string, string, syscall.RawConn) error) *net.Resolver {
	dialer := &net.Dialer{Control: control}
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, address)
		},
	}
}

func usableHostUnderlay(route hostUnderlay) bool {
	return route.iface.Index > 0 && route.iface.Name != "" &&
		route.iface.Flags&net.FlagUp != 0 && route.iface.Flags&net.FlagRunning != 0 &&
		route.iface.Flags&net.FlagLoopback == 0 && route.ipv4.Is4() && !route.tunnel &&
		!tunnelInterfaceName(route.iface.Name)
}

func selectHostUnderlay(routes []hostUnderlay) (hostUnderlay, error) {
	var selected hostUnderlay
	found := false
	for _, route := range routes {
		if !usableHostUnderlay(route) {
			continue
		}
		if !found || route.metric < selected.metric ||
			(route.metric == selected.metric && route.iface.Index < selected.iface.Index) ||
			(route.metric == selected.metric && route.iface.Index == selected.iface.Index && route.gateway.Compare(selected.gateway) < 0) {
			selected, found = route, true
		}
	}
	if !found {
		return hostUnderlay{}, fmt.Errorf("no usable non-TUN IPv4 default route for protected transport")
	}
	return selected, nil
}

func validateHostUnderlay(selected hostUnderlay, current []hostUnderlay) error {
	for _, route := range current {
		if usableHostUnderlay(route) && route.iface.Index == selected.iface.Index &&
			route.iface.Name == selected.iface.Name && route.gateway == selected.gateway {
			return nil
		}
	}
	return fmt.Errorf("selected underlay %s (index %d, gateway %s) is no longer usable; reconnect before enabling exit routing", selected.iface.Name, selected.iface.Index, selected.gateway)
}

func tunnelInterfaceName(name string) bool {
	name = strings.ToLower(name)
	for _, prefix := range []string{"tun", "utun", "tap", "ipsec", "wireguard", "wg", "p2p-vpn", "tailscale", "zerotier", "zt", "gif", "stf"} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

func interfaceIPv4(iface *net.Interface) (netip.Addr, error) {
	addrs, err := iface.Addrs()
	if err != nil {
		return netip.Addr{}, err
	}
	var selected netip.Addr
	for _, addr := range addrs {
		prefix, err := netip.ParsePrefix(addr.String())
		if err == nil && prefix.Addr().Is4() && prefix.Addr().IsGlobalUnicast() &&
			(!selected.IsValid() || prefix.Addr().Compare(selected) < 0) {
			selected = prefix.Addr()
		}
	}
	return selected, nil
}

// The callback skips only explicit loopback destinations/listen addresses.
// Wildcard listeners must be protected too, before bind/accept or upgrade.
func hostSocketControl(selected hostUnderlay, bind func(uintptr, string, hostUnderlay) error) func(string, string, syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return fmt.Errorf("protected socket address %q: %w", address, err)
		}
		if ip, err := netip.ParseAddr(host); err == nil && ip.IsLoopback() {
			return nil
		}
		switch network {
		case "tcp", "tcp4", "tcp6", "udp", "udp4", "udp6":
		default:
			return fmt.Errorf("unsupported protected socket network %q", network)
		}
		var bindErr error
		if err := c.Control(func(fd uintptr) { bindErr = bind(fd, network, selected) }); err != nil {
			return fmt.Errorf("control protected %s socket: %w", network, err)
		}
		if bindErr != nil {
			return fmt.Errorf("protect %s socket on %s: %w", network, selected.iface.Name, bindErr)
		}
		return nil
	}
}
