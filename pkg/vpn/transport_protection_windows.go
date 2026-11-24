//go:build windows

package vpn

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

type windowsUnderlayAdapter struct {
	metric uint32
	tunnel bool
	up     bool
}

func windowsUnderlayAdapters() (map[uint32]windowsUnderlayAdapter, error) {
	size := uint32(15 * 1024)
	for {
		buffer := make([]byte, size)
		first := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buffer[0]))
		err := windows.GetAdaptersAddresses(windows.AF_INET, windows.GAA_FLAG_INCLUDE_ALL_INTERFACES, 0, first, &size)
		if err == windows.ERROR_BUFFER_OVERFLOW {
			continue
		}
		if err != nil {
			return nil, err
		}
		adapters := make(map[uint32]windowsUnderlayAdapter)
		for adapter := first; adapter != nil; adapter = adapter.Next {
			description := strings.ToLower(windows.UTF16PtrToString(adapter.Description))
			tunnel := adapter.IfType == windows.IF_TYPE_TUNNEL
			for _, marker := range []string{"tap-windows", "wintun", "wireguard", "openvpn", "p2p-vpn", "tailscale", "zerotier"} {
				if strings.Contains(description, marker) {
					tunnel = true
				}
			}
			adapters[adapter.IfIndex] = windowsUnderlayAdapter{
				metric: adapter.Ipv4Metric, tunnel: tunnel,
				up: adapter.OperStatus == windows.IfOperStatusUp,
			}
		}
		return adapters, nil
	}
}

func discoverHostUnderlays() ([]hostUnderlay, error) {
	adapters, err := windowsUnderlayAdapters()
	if err != nil {
		return nil, err
	}
	var table *windows.MibIpForwardTable2
	if err := windows.GetIpForwardTable2(windows.AF_INET, &table); err != nil {
		return nil, err
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))
	var candidates []hostUnderlay
	for _, row := range table.Rows() {
		if row.DestinationPrefix.PrefixLength != 0 || row.DestinationPrefix.Prefix.Family != windows.AF_INET || row.Loopback != 0 || row.ValidLifetime == 0 {
			continue
		}
		adapter, ok := adapters[row.InterfaceIndex]
		if !ok || !adapter.up {
			continue
		}
		iface, err := net.InterfaceByIndex(int(row.InterfaceIndex))
		if err != nil {
			return nil, fmt.Errorf("read default interface %d: %w", row.InterfaceIndex, err)
		}
		ipv4, err := interfaceIPv4(iface)
		if err != nil {
			return nil, err
		}
		var gateway netip.Addr
		if row.NextHop.Family == windows.AF_INET {
			gateway = netip.AddrFrom4((*windows.RawSockaddrInet4)(unsafe.Pointer(&row.NextHop)).Addr)
		}
		candidates = append(candidates, hostUnderlay{
			iface: *iface, gateway: gateway,
			metric: uint64(row.Metric) + uint64(adapter.metric), ipv4: ipv4, tunnel: adapter.tunnel,
		})
	}
	return candidates, nil
}

// IP_UNICAST_IF expects a DWORD containing the interface index in network byte
// order, unlike IPV6_UNICAST_IF, which uses the ordinary host-order index.
func windowsIPv4InterfaceOption(index uint32) int {
	var encoded [4]byte
	binary.BigEndian.PutUint32(encoded[:], index)
	return int(binary.NativeEndian.Uint32(encoded[:]))
}

func bindHostSocket(fd uintptr, network string, selected hostUnderlay) error {
	socket := windows.Handle(fd)
	const unicastInterface = 31 // IP_UNICAST_IF and IPV6_UNICAST_IF (ws2ipdef.h).
	level, value := windows.IPPROTO_IP, windowsIPv4InterfaceOption(uint32(selected.iface.Index))
	switch network {
	case "tcp4", "udp4":
	case "tcp6", "udp6":
		level, value = windows.IPPROTO_IPV6, selected.iface.Index
	default:
		// Dialer/ListenConfig controls receive an explicit family. Manually
		// protected accepted sockets may use plain tcp/udp and are bound
		// already, so getsockname is valid there (not on unbound Winsock).
		addr, err := windows.Getsockname(socket)
		if err != nil {
			return err
		}
		switch addr.(type) {
		case *windows.SockaddrInet4:
		case *windows.SockaddrInet6:
			level, value = windows.IPPROTO_IPV6, selected.iface.Index
		default:
			return fmt.Errorf("unsupported socket family for underlay protection")
		}
	}
	return windows.SetsockoptInt(socket, level, unicastInterface, value)
}
