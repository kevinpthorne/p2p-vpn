//go:build windows

package vpn

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"strconv"

	"github.com/songgao/water"
)

func realTunConfig(ipCIDR string) water.Config {
	return water.Config{
		DeviceType: water.TUN,
		PlatformSpecificParams: water.PlatformSpecificParams{
			ComponentID: "tap0901", InterfaceName: "p2p-vpn", Network: ipCIDR,
		},
	}
}

func (r *RealTun) Configure(ipCIDR string) error {
	ip, ipNet, err := net.ParseCIDR(ipCIDR)
	if err != nil || ip.To4() == nil {
		return fmt.Errorf("invalid IPv4 CIDR %q", ipCIDR)
	}
	_, err = desktopCommand("netsh", "interface", "ipv4", "set", "address", "name="+r.Name(), "static", ip.String(), net.IP(ipNet.Mask).String())
	return err
}

func (r *RealTun) prepareRoute(cidr string) (desktopRoute, error) {
	device, err := net.InterfaceByName(r.Name())
	if err != nil {
		return desktopRoute{}, err
	}
	return desktopRoute{cidr: cidr, device: strconv.Itoa(device.Index), gateway: "0.0.0.0", metric: 1, identity: "3"}, nil
}

type windowsRouteRecord struct {
	DestinationPrefix string
	InterfaceIndex    int
	NextHop           string
	RouteMetric       int
	Protocol          int
}

func parseWindowsRoutes(output []byte, cidr string) ([]desktopRoute, error) {
	output = bytes.TrimSpace(bytes.TrimPrefix(output, []byte{0xef, 0xbb, 0xbf}))
	var records []windowsRouteRecord
	if len(output) == 0 {
		return nil, fmt.Errorf("empty Get-NetRoute result")
	}
	if output[0] == '{' {
		var record windowsRouteRecord
		if err := json.Unmarshal(output, &record); err != nil {
			return nil, err
		}
		records = append(records, record)
	} else if err := json.Unmarshal(output, &records); err != nil {
		return nil, err
	}
	var found []desktopRoute
	for _, record := range records {
		_, prefix, err := net.ParseCIDR(record.DestinationPrefix)
		if err != nil || record.InterfaceIndex <= 0 || net.ParseIP(record.NextHop).To4() == nil {
			return nil, fmt.Errorf("invalid Get-NetRoute record for %q", record.DestinationPrefix)
		}
		if prefix.String() == cidr {
			found = append(found, desktopRoute{cidr: cidr, device: strconv.Itoa(record.InterfaceIndex), gateway: record.NextHop, metric: record.RouteMetric, identity: strconv.Itoa(record.Protocol)})
		}
	}
	return found, nil
}

func (r *RealTun) findRoutes(cidr string) ([]desktopRoute, error) {
	// Structured output avoids localized netsh column names/error messages. No
	// caller-provided value is interpolated into the PowerShell program.
	output, err := desktopCommand("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "$ErrorActionPreference='Stop'; $routes=@(Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore | Select-Object DestinationPrefix,InterfaceIndex,NextHop,RouteMetric,Protocol); ConvertTo-Json -InputObject $routes -Compress")
	if err != nil {
		return nil, err
	}
	return parseWindowsRoutes(output, cidr)
}

func (r *RealTun) installRoute(route desktopRoute) error {
	_, err := desktopCommand("netsh", "interface", "ipv4", "add", "route", "prefix="+route.cidr, "interface="+route.device, "nexthop="+route.gateway, "metric="+strconv.Itoa(route.metric), "store=active")
	return err
}

func (r *RealTun) removeRoute(route desktopRoute) error {
	_, err := desktopCommand("netsh", "interface", "ipv4", "delete", "route", "prefix="+route.cidr, "interface="+route.device, "nexthop="+route.gateway, "store=active")
	return err
}
