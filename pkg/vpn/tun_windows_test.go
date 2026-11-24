//go:build windows

package vpn

import "testing"

func TestWindowsRouteIdentityParsing(t *testing.T) {
	output := []byte(`[{"DestinationPrefix":"0.0.0.0/0","InterfaceIndex":4,"NextHop":"192.0.2.1","RouteMetric":20,"Protocol":3},{"DestinationPrefix":"0.0.0.0/1","InterfaceIndex":7,"NextHop":"0.0.0.0","RouteMetric":1,"Protocol":3},{"DestinationPrefix":"128.0.0.0/1","InterfaceIndex":8,"NextHop":"0.0.0.0","RouteMetric":1,"Protocol":3}]`)
	for _, tc := range []struct {
		cidr, device, gateway string
		metric                int
	}{
		{"0.0.0.0/0", "4", "192.0.2.1", 20},
		{"0.0.0.0/1", "7", "0.0.0.0", 1},
		{"128.0.0.0/1", "8", "0.0.0.0", 1},
	} {
		routes, err := parseWindowsRoutes(output, tc.cidr)
		if err != nil {
			t.Fatal(err)
		}
		if len(routes) != 1 || routes[0].device != tc.device || routes[0].gateway != tc.gateway || routes[0].metric != tc.metric || routes[0].identity != "3" {
			t.Fatalf("%s: wrong route identity: %+v", tc.cidr, routes)
		}
	}
	for _, output := range []string{"", "Access denied", `{}`, `[{"DestinationPrefix":"0.0.0.0/1","InterfaceIndex":7,"NextHop":"bad"}]`} {
		if _, err := parseWindowsRoutes([]byte(output), "0.0.0.0/1"); err == nil {
			t.Fatalf("invalid command result accepted: %s", output)
		}
	}
}
