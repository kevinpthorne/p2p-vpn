//go:build darwin && !ios

package vpn

import (
	"fmt"
	"net"
	"testing"
)

func TestDarwinRouteIdentityParsing(t *testing.T) {
	output := []byte("Routing tables\n\nInternet:\nDestination        Gateway            Flags        Netif Expire\ndefault            192.0.2.1          UGScg         en0\n0/1                link#7             UCS           utun7\n128.0/1            link#8             UCS           en1\n10.20.30/24        link#7             UCS           utun7\n")
	for _, tc := range []struct{ cidr, device, gateway string }{
		{"0.0.0.0/0", "en0", "192.0.2.1"},
		{"0.0.0.0/1", "utun7", "link#7"},
		{"128.0.0.0/1", "en1", "link#8"},
		{"10.20.30.0/24", "utun7", "link#7"},
	} {
		routes, err := parseDarwinRoutes(output, tc.cidr)
		if err != nil {
			t.Fatal(err)
		}
		if len(routes) != 1 || routes[0].device != tc.device || routes[0].gateway != tc.gateway {
			t.Fatalf("%s: wrong route identity: %+v", tc.cidr, routes)
		}
	}
	if _, err := parseDarwinRoutes([]byte("permission denied"), "0.0.0.0/1"); err == nil {
		t.Fatal("unrecognized command output treated as missing route")
	}
}

type darwinNamedGatewayFixture struct {
	*desktopRouteFixture
	iface *net.Interface
}

func (f *darwinNamedGatewayFixture) prepareRoute(cidr string) (desktopRoute, error) {
	return desktopRoute{cidr: cidr, device: f.iface.Name, gateway: fmt.Sprintf("link#%d", f.iface.Index)}, nil
}

func (f *darwinNamedGatewayFixture) findRoutes(cidr string) ([]desktopRoute, error) {
	output := "Destination Gateway Flags Netif\n"
	for _, route := range f.routes[cidr] {
		gateway := route.gateway
		if gateway == fmt.Sprintf("link#%d", f.iface.Index) {
			gateway = f.iface.Name
		}
		output += fmt.Sprintf("%s %s USc %s\n", cidr, gateway, route.device)
	}
	return parseDarwinRoutes([]byte(output), cidr)
}

func TestDarwinNamedInterfaceGatewayOwnership(t *testing.T) {
	iface, err := net.InterfaceByName("lo0")
	if err != nil {
		t.Fatal(err)
	}
	f := &darwinNamedGatewayFixture{desktopRouteFixture: newDesktopRouteFixture(), iface: iface}
	owner := newDesktopRouteOwner(f)
	const cidr = "10.100.1.0/24"
	if err := owner.add(cidr); err != nil {
		t.Fatal(err)
	}
	if err := owner.add(cidr); err != nil {
		t.Fatalf("kernel interface-name rendering lost route ownership: %v", err)
	}
	if err := owner.delete(cidr); err != nil {
		t.Fatalf("owned route could not be removed: %v", err)
	}
	if len(f.routes[cidr]) != 0 {
		t.Fatal("owned route remained after deletion")
	}
	if err := owner.add(cidr); err != nil {
		t.Fatal(err)
	}
	f.routes[cidr][0].gateway = "198.51.100.1"
	if err := owner.delete(cidr); err == nil {
		t.Fatal("changed gateway was incorrectly accepted as an owned route")
	}
	if f.routes[cidr][0].gateway != "198.51.100.1" {
		t.Fatal("foreign route was modified")
	}
}
