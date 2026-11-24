//go:build darwin && !ios

package vpn

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"reflect"
	"strings"
	"syscall"
	"testing"

	"github.com/songgao/water"
)

const scopedDefaultFlags = syscall.RTF_UP | syscall.RTF_GATEWAY | syscall.RTF_STATIC | syscall.RTF_IFSCOPE

type darwinScopedFixture struct {
	selected                              hostUnderlay
	routes                                []darwinScopedDefaultRoute
	events                                []string
	reads                                 int
	readErrors                            map[int]error
	addError, deleteError, configureError error
}

func newDarwinScopedFixture(t *testing.T) *darwinScopedFixture {
	t.Helper()
	// Only the interface name/index are checked against the host. All routing,
	// device I/O and commands are fixtures; this test never changes host routes.
	iface, err := net.InterfaceByName("lo0")
	if err != nil {
		t.Fatal(err)
	}
	return &darwinScopedFixture{
		selected:   testHostUnderlay(iface.Index, iface.Name, 3),
		readErrors: make(map[int]error),
	}
}

func (f *darwinScopedFixture) route() darwinScopedDefaultRoute {
	return darwinScopedDefaultRoute{index: f.selected.iface.Index, gateway: f.selected.gateway, flags: scopedDefaultFlags, metric: 11}
}

func (f *darwinScopedFixture) read(index int) ([]darwinScopedDefaultRoute, error) {
	f.reads++
	if index != f.selected.iface.Index {
		return nil, errors.New("wrong pinned interface")
	}
	if err := f.readErrors[f.reads]; err != nil {
		return nil, err
	}
	return append([]darwinScopedDefaultRoute(nil), f.routes...), nil
}

func (f *darwinScopedFixture) command(name string, args ...string) ([]byte, error) {
	f.events = append(f.events, name+" "+strings.Join(args, " "))
	if name == "ifconfig" {
		return nil, f.configureError
	}
	if name != "route" || len(args) != 7 || args[0] != "-n" || args[2] != "-inet" || args[3] != "default" || args[4] != f.selected.gateway.String() || args[5] != "-ifscope" || args[6] != f.selected.iface.Name {
		return nil, errors.New("unexpected scoped route command")
	}
	switch args[1] {
	case "add":
		if f.addError != nil {
			return nil, f.addError
		}
		f.routes = append(f.routes, f.route())
	case "delete":
		if f.deleteError != nil {
			return nil, f.deleteError
		}
		f.routes = nil
	default:
		return nil, errors.New("unexpected route operation")
	}
	return nil, nil
}

func (f *darwinScopedFixture) owner() *darwinScopedDefault {
	return &darwinScopedDefault{selected: f.selected, read: f.read, command: f.command}
}

func TestDarwinScopedDefaultOwnership(t *testing.T) {
	t.Run("owned scope created and released", func(t *testing.T) {
		f := newDarwinScopedFixture(t)
		o := f.owner()
		if err := o.acquire(); err != nil {
			t.Fatal(err)
		}
		if o.owned == nil || *o.owned != f.route() {
			t.Fatal("kernel flags/metric identity was not retained")
		}
		if err := o.close(); err != nil {
			t.Fatal(err)
		}
		if err := o.close(); err != nil {
			t.Fatal(err)
		}
		if len(f.routes) != 0 || len(f.events) != 2 {
			t.Fatalf("scope lifecycle: routes=%v events=%v", f.routes, f.events)
		}
	})
	t.Run("identical foreign scope preserved", func(t *testing.T) {
		f := newDarwinScopedFixture(t)
		foreign := f.route()
		f.routes = []darwinScopedDefaultRoute{foreign}
		o := f.owner()
		if err := o.acquire(); err != nil {
			t.Fatal(err)
		}
		if err := o.close(); err != nil {
			t.Fatal(err)
		}
		if o.owned != nil || len(f.events) != 0 || !reflect.DeepEqual(f.routes, []darwinScopedDefaultRoute{foreign}) {
			t.Fatal("foreign scope was claimed or changed")
		}
	})
	for _, mutation := range []string{"gateway", "index", "scope", "reject", "blackhole", "down", "duplicate"} {
		t.Run("foreign mismatch "+mutation, func(t *testing.T) {
			f := newDarwinScopedFixture(t)
			route := f.route()
			switch mutation {
			case "gateway":
				route.gateway = netip.MustParseAddr("192.0.2.254")
			case "index":
				route.index++
			case "scope":
				route.flags &^= syscall.RTF_IFSCOPE
			case "reject":
				route.flags |= syscall.RTF_REJECT
			case "blackhole":
				route.flags |= syscall.RTF_BLACKHOLE
			case "down":
				route.flags &^= syscall.RTF_UP
			}
			f.routes = []darwinScopedDefaultRoute{route}
			if mutation == "duplicate" {
				f.routes = append(f.routes, route)
			}
			before := append([]darwinScopedDefaultRoute(nil), f.routes...)
			o := f.owner()
			if err := o.acquire(); err == nil {
				t.Fatal("conflicting scope accepted")
			}
			if err := o.close(); err != nil {
				t.Fatal(err)
			}
			if len(f.events) != 0 || !reflect.DeepEqual(f.routes, before) {
				t.Fatal("conflicting foreign scope was mutated")
			}
		})
	}
}

func TestDarwinScopedDefaultCleanupIdentity(t *testing.T) {
	for _, mutation := range []string{"gateway", "index", "flags", "metric", "duplicate"} {
		t.Run(mutation, func(t *testing.T) {
			f := newDarwinScopedFixture(t)
			o := f.owner()
			if err := o.acquire(); err != nil {
				t.Fatal(err)
			}
			switch mutation {
			case "gateway":
				f.routes[0].gateway = netip.MustParseAddr("192.0.2.254")
			case "index":
				f.routes[0].index++
			case "flags":
				f.routes[0].flags ^= syscall.RTF_STATIC
			case "metric":
				f.routes[0].metric++
			case "duplicate":
				f.routes = append(f.routes, f.routes[0])
			}
			before := append([]darwinScopedDefaultRoute(nil), f.routes...)
			if err := o.close(); err == nil {
				t.Fatal("changed foreign identity was deleted")
			}
			if len(f.events) != 1 || !reflect.DeepEqual(f.routes, before) || !o.installed {
				t.Fatal("changed route was mutated or ownership error lost")
			}
		})
	}
	t.Run("externally removed scope", func(t *testing.T) {
		f := newDarwinScopedFixture(t)
		o := f.owner()
		if err := o.acquire(); err != nil {
			t.Fatal(err)
		}
		f.routes = nil
		if err := o.close(); err != nil {
			t.Fatal(err)
		}
		if len(f.events) != 1 || o.installed {
			t.Fatal("missing route caused a deletion")
		}
	})
}

func TestDarwinScopedDefaultFailures(t *testing.T) {
	failure := errors.New("fixture operation failed")
	t.Run("initial inspection", func(t *testing.T) {
		f := newDarwinScopedFixture(t)
		f.readErrors[1] = failure
		if err := f.owner().acquire(); !errors.Is(err, failure) {
			t.Fatalf("inspection error lost: %v", err)
		}
		if len(f.events) != 0 {
			t.Fatal("inspection failure mutated routing")
		}
	})
	t.Run("installation", func(t *testing.T) {
		f := newDarwinScopedFixture(t)
		f.addError = failure
		o := f.owner()
		if err := o.acquire(); !errors.Is(err, failure) {
			t.Fatalf("install error lost: %v", err)
		}
		if err := o.close(); err != nil {
			t.Fatal(err)
		}
		if len(f.routes) != 0 || len(f.events) != 1 || o.installed {
			t.Fatal("failed installation claimed a route")
		}
	})
	t.Run("post-install inspection fails closed", func(t *testing.T) {
		f := newDarwinScopedFixture(t)
		f.readErrors[2] = failure
		o := f.owner()
		if err := o.acquire(); !errors.Is(err, failure) {
			t.Fatalf("verification error lost: %v", err)
		}
		if err := o.close(); err == nil {
			t.Fatal("unverified ownership reported successful rollback")
		}
		if len(f.events) != 1 || !o.installed {
			t.Fatal("unverified route was blindly deleted or ownership discarded")
		}
	})
	t.Run("cleanup inspection", func(t *testing.T) {
		f := newDarwinScopedFixture(t)
		o := f.owner()
		if err := o.acquire(); err != nil {
			t.Fatal(err)
		}
		f.readErrors[3] = failure
		if err := o.close(); !errors.Is(err, failure) {
			t.Fatalf("cleanup inspection error lost: %v", err)
		}
		if len(f.events) != 1 || !o.installed {
			t.Fatal("uninspectable route was deleted or ownership discarded")
		}
		if err := o.close(); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("removal", func(t *testing.T) {
		f := newDarwinScopedFixture(t)
		o := f.owner()
		if err := o.acquire(); err != nil {
			t.Fatal(err)
		}
		f.deleteError = failure
		if err := o.close(); !errors.Is(err, failure) {
			t.Fatalf("remove error lost: %v", err)
		}
		if len(f.routes) != 1 || !o.installed {
			t.Fatal("failed cleanup lost ownership")
		}
		f.deleteError = nil
		if err := o.close(); err != nil {
			t.Fatal(err)
		}
	})
}

type darwinCaptureFixture struct {
	*desktopRouteFixture
	events *[]string
}

func (f *darwinCaptureFixture) installRoute(route desktopRoute) error {
	*f.events = append(*f.events, "capture add "+route.cidr)
	return f.desktopRouteFixture.installRoute(route)
}
func (f *darwinCaptureFixture) removeRoute(route desktopRoute) error {
	*f.events = append(*f.events, "capture delete "+route.cidr)
	return f.desktopRouteFixture.removeRoute(route)
}

type darwinTunCloseFixture struct {
	f     *darwinScopedFixture
	err   error
	calls int
}

func (*darwinTunCloseFixture) Read([]byte) (int, error)    { return 0, io.EOF }
func (*darwinTunCloseFixture) Write(p []byte) (int, error) { return len(p), nil }
func (c *darwinTunCloseFixture) Close() error {
	c.calls++
	c.f.events = append(c.f.events, "tun close")
	return c.err
}

func newDarwinRealTunFixture(t *testing.T) (*RealTun, *darwinScopedFixture, *darwinCaptureFixture, *darwinTunCloseFixture) {
	t.Helper()
	f := newDarwinScopedFixture(t)
	device := &darwinTunCloseFixture{f: f}
	r := &RealTun{ifce: &water.Interface{ReadWriteCloser: device}}
	capture := &darwinCaptureFixture{desktopRouteFixture: newDesktopRouteFixture(), events: &f.events}
	r.routesOnce.Do(func() { r.routes = newDesktopRouteOwner(capture) })
	// Deliberately make diagnostic fields disagree: only the private discovery
	// result may select the scope used by protected sockets and the TUN.
	options := &HostNetworkOptions{underlay: &f.selected, UnderlayInterface: &net.Interface{Index: 999, Name: "wrong"}}
	if err := r.setHostNetworkOptions(options); err != nil {
		t.Fatal(err)
	}
	return r, f, capture, device
}

func TestDarwinRealTunUnderlayLifetime(t *testing.T) {
	r, f, _, device := newDarwinRealTunFixture(t)
	if err := r.configureDarwin("10.200.0.2/24", f.read, f.command); err != nil {
		t.Fatal(err)
	}
	if err := r.AddRoute("0.0.0.0/0"); err != nil {
		t.Fatal(err)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	before := append([]string(nil), f.events...)
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	if device.calls != 1 || !reflect.DeepEqual(f.events, before) || len(f.routes) != 0 {
		t.Fatal("close was not once-only or leaked its scope")
	}
	want := []string{
		"route -n add -inet default 192.0.2.1 -ifscope lo0",
		"ifconfig  10.200.0.2 10.200.0.2 netmask 255.255.255.0 up",
		"capture add 10.200.0.0/24", "capture add 0.0.0.0/1", "capture add 128.0.0.0/1",
		"capture delete 0.0.0.0/1", "capture delete 10.200.0.0/24", "capture delete 128.0.0.0/1",
		"tun close", "route -n delete -inet default 192.0.2.1 -ifscope lo0",
	}
	if !reflect.DeepEqual(f.events, want) {
		t.Fatalf("unsafe lifecycle ordering:\n%v\nwant:\n%v", f.events, want)
	}
	if err := r.configureDarwin("10.200.0.2/24", f.read, f.command); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("configure after close: %v", err)
	}
	if err := r.AddRoute("0.0.0.0/0"); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("capture after close: %v", err)
	}
}

func TestDarwinRealTunStartupRollback(t *testing.T) {
	failure := errors.New("configuration failed")
	for _, stage := range []string{"scope install", "ifconfig", "mesh route"} {
		t.Run(stage, func(t *testing.T) {
			r, f, capture, device := newDarwinRealTunFixture(t)
			switch stage {
			case "scope install":
				f.addError = failure
			case "ifconfig":
				f.configureError = failure
			case "mesh route":
				capture.addErrors["10.200.0.0/24"] = failure
			}
			err := r.configureDarwin("10.200.0.2/24", f.read, f.command)
			if !errors.Is(err, failure) {
				t.Fatalf("startup error lost: %v", err)
			}
			if closeErr := r.Close(); closeErr != nil {
				t.Fatal(closeErr)
			}
			if len(f.routes) != 0 || device.calls != 1 {
				t.Fatal("startup failure leaked an owned scope or device")
			}
			if stage == "scope install" && len(f.events) != 2 {
				t.Fatalf("capture started after protection failed: %v", f.events)
			}
		})
	}
}

func TestDarwinRealTunCleanupFailures(t *testing.T) {
	routeFailure := errors.New("capture route removal failed")
	tunFailure := errors.New("device close failed")
	scopeFailure := errors.New("scope removal failed")
	for _, mode := range []string{"capture failure", "device failure", "both fail", "scope failure"} {
		t.Run(mode, func(t *testing.T) {
			r, f, capture, device := newDarwinRealTunFixture(t)
			if err := r.configureDarwin("10.200.0.2/24", f.read, f.command); err != nil {
				t.Fatal(err)
			}
			if err := r.AddRoute("0.0.0.0/0"); err != nil {
				t.Fatal(err)
			}
			if mode == "capture failure" || mode == "both fail" {
				capture.deleteErrors["0.0.0.0/1"] = routeFailure
			}
			if mode == "device failure" || mode == "both fail" {
				device.err = tunFailure
			}
			if mode == "scope failure" {
				f.deleteError = scopeFailure
			}
			err := r.Close()
			if err == nil {
				t.Fatal("cleanup failure suppressed")
			}
			if mode == "both fail" && (!errors.Is(err, routeFailure) || !errors.Is(err, tunFailure)) {
				t.Fatalf("joined failures lost: %v", err)
			}
			if mode == "scope failure" && !errors.Is(err, scopeFailure) {
				t.Fatalf("scope failure lost: %v", err)
			}
			retained := mode == "both fail" || mode == "scope failure"
			if (len(f.routes) == 1) != retained {
				t.Fatalf("unsafe scope retirement: mode=%s routes=%v", mode, f.routes)
			}
			before := append([]string(nil), f.events...)
			if again := r.Close(); again != err || !reflect.DeepEqual(f.events, before) {
				t.Fatal("cleanup error was not retained or cleanup repeated")
			}
		})
	}
}

func scopedRouteMessage(index int, flags int, destination, gateway, mask [4]byte) *syscall.RouteMessage {
	data := make([]byte, 3*16)
	for i, addr := range [][4]byte{destination, gateway, mask} {
		data[i*16] = 16
		data[i*16+1] = syscall.AF_INET
		copy(data[i*16+4:i*16+8], addr[:])
	}
	return &syscall.RouteMessage{Header: syscall.RtMsghdr{Index: uint16(index), Flags: int32(flags), Addrs: syscall.RTA_DST | syscall.RTA_GATEWAY | syscall.RTA_NETMASK, Rmx: syscall.RtMetrics{Hopcount: 17}}, Data: data}
}

func TestDarwinScopedDefaultKernelIdentity(t *testing.T) {
	gateway := [4]byte{192, 0, 2, 1}
	messages := []syscall.RoutingMessage{
		scopedRouteMessage(14, scopedDefaultFlags&^syscall.RTF_IFSCOPE, [4]byte{}, gateway, [4]byte{}), // Original global default.
		scopedRouteMessage(15, scopedDefaultFlags, [4]byte{}, gateway, [4]byte{}),                      // Another interface's scope.
		scopedRouteMessage(14, scopedDefaultFlags, [4]byte{}, gateway, [4]byte{128, 0, 0, 0}),          // Capture /1, not default.
		scopedRouteMessage(14, scopedDefaultFlags, [4]byte{128, 0, 0, 0}, gateway, [4]byte{128, 0, 0, 0}),
		scopedRouteMessage(14, scopedDefaultFlags, [4]byte{}, gateway, [4]byte{}),
	}
	found, err := parseDarwinScopedDefaults(messages, 14)
	if err != nil {
		t.Fatal(err)
	}
	want := []darwinScopedDefaultRoute{{index: 14, gateway: netip.AddrFrom4(gateway), flags: scopedDefaultFlags, metric: 17}}
	if !reflect.DeepEqual(found, want) {
		t.Fatalf("scope/metric/flags identity lost: %v; want %v", found, want)
	}
}
