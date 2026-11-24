package vpn

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"syscall"
	"testing"
)

func testHostUnderlay(index int, name string, metric uint64) hostUnderlay {
	return hostUnderlay{
		iface:   net.Interface{Index: index, Name: name, Flags: net.FlagUp | net.FlagRunning},
		gateway: netip.MustParseAddr("192.0.2.1"), metric: metric, ipv4: netip.MustParseAddr("192.0.2.2"),
	}
}

func TestSelectHostUnderlay(t *testing.T) {
	slow := testHostUnderlay(2, "ethernet0", 30)
	fast := testHostUnderlay(9, "wifi0", 10)
	tie := testHostUnderlay(4, "ethernet1", 10)
	tun := testHostUnderlay(1, "tun0", 0)
	renamedTun := testHostUnderlay(3, "vpn-adapter", 0)
	renamedTun.tunnel = true
	down := testHostUnderlay(5, "ethernet2", 0)
	down.iface.Flags &^= net.FlagUp
	noCarrier := testHostUnderlay(6, "ethernet3", 0)
	noCarrier.iface.Flags &^= net.FlagRunning
	loopback := testHostUnderlay(7, "lo0", 0)
	loopback.iface.Flags |= net.FlagLoopback
	ipv6Only := testHostUnderlay(8, "ethernet4", 0)
	ipv6Only.ipv4 = netip.Addr{}
	routes := []hostUnderlay{slow, fast, tun, down, loopback, ipv6Only, renamedTun, noCarrier, tie}
	selected, err := selectHostUnderlay(routes)
	if err != nil {
		t.Fatal(err)
	}
	if selected.iface.Index != tie.iface.Index {
		t.Fatalf("selected interface %d, want metric/index winner %d", selected.iface.Index, tie.iface.Index)
	}
	// Input order cannot change the winner.
	for i, j := 0, len(routes)-1; i < j; i, j = i+1, j-1 {
		routes[i], routes[j] = routes[j], routes[i]
	}
	selected, err = selectHostUnderlay(routes)
	if err != nil || selected.iface.Index != tie.iface.Index {
		t.Fatalf("reordered selection = %+v, %v", selected, err)
	}
	if _, err := selectHostUnderlay([]hostUnderlay{tun, renamedTun, down, loopback, ipv6Only, noCarrier}); err == nil {
		t.Fatal("unusable defaults must not fall back to an unprotected route")
	}
}

func TestValidateHostUnderlayPinsConnection(t *testing.T) {
	selected := testHostUnderlay(4, "ethernet0", 20)
	newBest := testHostUnderlay(5, "wifi0", 1)
	if err := validateHostUnderlay(selected, []hostUnderlay{newBest, selected}); err != nil {
		t.Fatalf("another lower-metric default must not move the connection: %v", err)
	}
	cases := map[string]hostUnderlay{
		"replacement index": selected,
		"replacement name":  selected,
		"gateway changed":   selected,
		"down":              selected,
		"no ipv4":           selected,
		"became tunnel":     selected,
	}
	changed := cases["replacement index"]
	changed.iface.Index++
	cases["replacement index"] = changed
	changed = cases["replacement name"]
	changed.iface.Name = "replacement"
	cases["replacement name"] = changed
	changed = cases["gateway changed"]
	changed.gateway = netip.MustParseAddr("192.0.2.254")
	cases["gateway changed"] = changed
	changed = cases["down"]
	changed.iface.Flags &^= net.FlagUp
	cases["down"] = changed
	changed = cases["no ipv4"]
	changed.ipv4 = netip.Addr{}
	cases["no ipv4"] = changed
	changed = cases["became tunnel"]
	changed.tunnel = true
	cases["became tunnel"] = changed
	for name, changed := range cases {
		t.Run(name, func(t *testing.T) {
			if err := validateHostUnderlay(selected, []hostUnderlay{newBest, changed}); err == nil {
				t.Fatal("exit activation must fail rather than select a new underlay")
			}
		})
	}
	if err := validateHostUnderlay(selected, nil); err == nil {
		t.Fatal("removed default must fail exit activation")
	}
}

type hostTestRawConn struct {
	fd    uintptr
	err   error
	calls int
}

func (c *hostTestRawConn) Control(f func(uintptr)) error {
	c.calls++
	if c.err != nil {
		return c.err
	}
	f(c.fd)
	return nil
}
func (*hostTestRawConn) Read(func(uintptr) bool) error  { panic("unexpected Read") }
func (*hostTestRawConn) Write(func(uintptr) bool) error { panic("unexpected Write") }

var _ syscall.RawConn = (*hostTestRawConn)(nil)

func TestHostSocketControl(t *testing.T) {
	selected := testHostUnderlay(4, "ethernet0", 10)
	for _, address := range []string{"127.0.0.1:53", "127.1.2.3:4001", "[::1]:4001", "[::ffff:127.0.0.1]:4001"} {
		t.Run("loopback "+address, func(t *testing.T) {
			raw := &hostTestRawConn{}
			control := hostSocketControl(selected, func(uintptr, string, hostUnderlay) error {
				t.Fatal("loopback socket must not bind to the physical interface")
				return nil
			})
			if err := control("udp4", address, raw); err != nil {
				t.Fatal(err)
			}
			if raw.calls != 0 {
				t.Fatal("loopback socket reached raw control")
			}
		})
	}
	for _, address := range []string{"0.0.0.0:0", ":4001", "[::]:0", "192.0.2.10:4001", "[2001:db8::1]:4001"} {
		t.Run("protected "+address, func(t *testing.T) {
			raw := &hostTestRawConn{fd: 123}
			bound := 0
			control := hostSocketControl(selected, func(fd uintptr, network string, route hostUnderlay) error {
				bound++
				if fd != raw.fd || network != "tcp6" || route.iface.Index != selected.iface.Index {
					t.Fatalf("wrong protected socket arguments: %d %s %+v", fd, network, route)
				}
				return nil
			})
			if err := control("tcp6", address, raw); err != nil {
				t.Fatal(err)
			}
			if raw.calls != 1 || bound != 1 {
				t.Fatalf("control calls=%d, bind calls=%d", raw.calls, bound)
			}
		})
	}
	sentinel := errors.New("protection denied")
	control := hostSocketControl(selected, func(uintptr, string, hostUnderlay) error { return sentinel })
	if err := control("tcp4", "192.0.2.10:4001", &hostTestRawConn{}); !errors.Is(err, sentinel) {
		t.Fatalf("socket protection failure was lost: %v", err)
	}
	if err := control("tcp4", "192.0.2.10:4001", &hostTestRawConn{err: sentinel}); !errors.Is(err, sentinel) {
		t.Fatalf("raw control failure was lost: %v", err)
	}
	if err := control("tcp4", "not-a-socket-address", &hostTestRawConn{}); err == nil {
		t.Fatal("malformed address accepted")
	}
	if err := control("unix", ":4001", &hostTestRawConn{}); err == nil {
		t.Fatal("unsupported socket network accepted")
	}
}

func TestProtectedResolverSocketFailure(t *testing.T) {
	sentinel := errors.New("DNS socket protection denied")
	for _, network := range []string{"udp", "tcp"} {
		t.Run(network, func(t *testing.T) {
			called := false
			resolver := protectedHostResolver(func(actualNetwork, address string, c syscall.RawConn) error {
				called = true
				if actualNetwork != network+"4" || address != "192.0.2.53:53" {
					t.Fatalf("unexpected DNS socket %s %s", actualNetwork, address)
				}
				return sentinel
			})
			if !resolver.PreferGo {
				t.Fatal("protected DNS must not use an unprotected system resolver")
			}
			// The callback rejects before connect/send, without requiring a
			// real DNS server or privileged socket options.
			conn, err := resolver.Dial(context.Background(), network, "192.0.2.53:53")
			if conn != nil {
				conn.Close()
				t.Fatal("DNS protection failure returned a connection")
			}
			if !called || !errors.Is(err, sentinel) {
				t.Fatalf("DNS dial bypassed protection: called=%v err=%v", called, err)
			}
		})
	}
}
