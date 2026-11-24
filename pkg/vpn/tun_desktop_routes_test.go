//go:build (linux && !android) || (darwin && !ios) || windows

package vpn

import (
	"errors"
	"io"
	"reflect"
	"testing"
)

type desktopRouteFixture struct {
	routes       map[string][]desktopRoute
	operations   []string
	addErrors    map[string]error
	deleteErrors map[string]error
	queryError   error
}

func newDesktopRouteFixture() *desktopRouteFixture {
	return &desktopRouteFixture{routes: make(map[string][]desktopRoute), addErrors: make(map[string]error), deleteErrors: make(map[string]error)}
}

func (f *desktopRouteFixture) prepareRoute(cidr string) (desktopRoute, error) {
	return desktopRoute{cidr: cidr, device: "tun-test", gateway: "link#7", identity: "owned"}, nil
}

func (f *desktopRouteFixture) findRoutes(cidr string) ([]desktopRoute, error) {
	return append([]desktopRoute(nil), f.routes[cidr]...), f.queryError
}

func (f *desktopRouteFixture) installRoute(route desktopRoute) error {
	f.operations = append(f.operations, "add "+route.cidr)
	if err := f.addErrors[route.cidr]; err != nil {
		return err
	}
	f.routes[route.cidr] = append(f.routes[route.cidr], route)
	return nil
}

func (f *desktopRouteFixture) removeRoute(route desktopRoute) error {
	f.operations = append(f.operations, "delete "+route.cidr)
	if err := f.deleteErrors[route.cidr]; err != nil {
		return err
	}
	delete(f.routes, route.cidr)
	return nil
}

func TestDesktopSplitDefaultOwnership(t *testing.T) {
	f := newDesktopRouteFixture()
	physicalDefault := desktopRoute{cidr: "0.0.0.0/0", device: "physical", gateway: "192.0.2.1"}
	f.routes[physicalDefault.cidr] = []desktopRoute{physicalDefault}
	o := newDesktopRouteOwner(f)
	if err := o.add("0.0.0.0/0"); err != nil {
		t.Fatal(err)
	}
	if err := o.add("0.0.0.0/0"); err != nil {
		t.Fatal(err)
	}
	if err := o.add("0.0.0.0/1"); err != nil {
		t.Fatal(err)
	}
	if err := o.delete("0.0.0.0/0"); err != nil {
		t.Fatal(err)
	}
	if len(f.routes["0.0.0.0/1"]) != 1 {
		t.Fatal("shared physical /1 removed")
	}
	if err := o.delete("0.0.0.0/1"); err != nil {
		t.Fatal(err)
	}
	want := []string{"add 0.0.0.0/1", "add 128.0.0.0/1", "delete 128.0.0.0/1", "delete 0.0.0.0/1"}
	if !reflect.DeepEqual(f.operations, want) {
		t.Fatalf("operations %v; want %v", f.operations, want)
	}
	if !reflect.DeepEqual(f.routes["0.0.0.0/0"], []desktopRoute{physicalDefault}) {
		t.Fatal("physical default changed")
	}
}

func TestDesktopSplitDefaultRollback(t *testing.T) {
	for _, rollbackFails := range []bool{false, true} {
		name := "successful rollback"
		if rollbackFails {
			name = "retained cleanup ownership"
		}
		t.Run(name, func(t *testing.T) {
			f := newDesktopRouteFixture()
			addFailure := errors.New("second half failed")
			deleteFailure := errors.New("rollback failed")
			f.addErrors["128.0.0.0/1"] = addFailure
			if rollbackFails {
				f.deleteErrors["0.0.0.0/1"] = deleteFailure
			}
			o := newDesktopRouteOwner(f)
			err := o.add("0.0.0.0/0")
			if !errors.Is(err, addFailure) {
				t.Fatalf("missing primary error: %v", err)
			}
			if len(o.active) != 0 {
				t.Fatal("failed logical route activated")
			}
			if rollbackFails {
				if !errors.Is(err, deleteFailure) || len(o.owned) != 1 {
					t.Fatalf("rollback ownership/error lost: %v, %v", o.owned, err)
				}
				delete(f.deleteErrors, "0.0.0.0/1")
			}
			if err := o.close(); err != nil {
				t.Fatal(err)
			}
			if len(o.owned) != 0 || len(f.routes) != 0 {
				t.Fatal("close leaked partial routes")
			}
			if err := o.close(); err != nil {
				t.Fatal(err)
			}
			if err := o.add("10.0.0.0/24"); !errors.Is(err, io.ErrClosedPipe) {
				t.Fatalf("post-close add: %v", err)
			}
		})
	}
}

func TestDesktopForeignRouteConflict(t *testing.T) {
	for _, device := range []string{"physical", "tun-test"} {
		t.Run(device, func(t *testing.T) {
			f := newDesktopRouteFixture()
			foreign := desktopRoute{cidr: "128.0.0.0/1", device: device, gateway: "link#7", identity: "owned"}
			f.routes[foreign.cidr] = []desktopRoute{foreign}
			o := newDesktopRouteOwner(f)
			if err := o.add("0.0.0.0/0"); err == nil {
				t.Fatal("accepted foreign route")
			}
			if err := o.delete("0.0.0.0/0"); err != nil {
				t.Fatal(err)
			}
			if err := o.close(); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(f.routes[foreign.cidr], []desktopRoute{foreign}) {
				t.Fatal("foreign route was changed")
			}
			want := []string{"add 0.0.0.0/1", "delete 0.0.0.0/1"}
			if !reflect.DeepEqual(f.operations, want) {
				t.Fatalf("unexpected OS operations: %v", f.operations)
			}
		})
	}
}

func TestDesktopRepeatedAddVerifiesOwnership(t *testing.T) {
	f := newDesktopRouteFixture()
	o := newDesktopRouteOwner(f)
	if err := o.add("10.20.30.55/24"); err != nil {
		t.Fatal(err)
	}
	if err := o.add("10.20.30.0/24"); err != nil {
		t.Fatal(err)
	}
	if len(f.operations) != 1 {
		t.Fatal("repeated add touched OS")
	}
	changed := f.routes["10.20.30.0/24"][0]
	changed.gateway = "foreign-gateway"
	f.routes[changed.cidr] = []desktopRoute{changed}
	if err := o.add(changed.cidr); err == nil {
		t.Fatal("repeated add failed to verify existing route")
	}
	if err := o.delete(changed.cidr); err == nil {
		t.Fatal("deleted externally replaced route")
	}
	if len(f.operations) != 1 {
		t.Fatalf("foreign route touched: %v", f.operations)
	}
	if err := o.close(); err == nil {
		t.Fatal("cleanup falsely claimed success")
	}
	if !reflect.DeepEqual(f.routes[changed.cidr], []desktopRoute{changed}) {
		t.Fatal("replaced route changed")
	}
}

func TestDesktopDeleteFailureRetainsOwnership(t *testing.T) {
	f := newDesktopRouteFixture()
	o := newDesktopRouteOwner(f)
	if err := o.add("10.20.30.0/24"); err != nil {
		t.Fatal(err)
	}
	failure := errors.New("delete failed")
	f.deleteErrors["10.20.30.0/24"] = failure
	if err := o.delete("10.20.30.0/24"); !errors.Is(err, failure) {
		t.Fatalf("delete: %v", err)
	}
	if len(o.owned) != 1 {
		t.Fatal("lost cleanup ownership")
	}
	delete(f.deleteErrors, "10.20.30.0/24")
	if err := o.close(); err != nil {
		t.Fatal(err)
	}
	if len(f.routes) != 0 {
		t.Fatal("cleanup did not retry")
	}
}

func TestDesktopRouteQueryFailureDoesNotClaimSuccess(t *testing.T) {
	f := newDesktopRouteFixture()
	o := newDesktopRouteOwner(f)
	if err := o.add("10.0.0.0/24"); err != nil {
		t.Fatal(err)
	}
	failure := errors.New("route query failed")
	f.queryError = failure
	if err := o.add("10.0.0.0/24"); !errors.Is(err, failure) {
		t.Fatalf("add: %v", err)
	}
	if err := o.close(); !errors.Is(err, failure) {
		t.Fatalf("close: %v", err)
	}
	if len(o.owned) != 1 || len(f.operations) != 1 {
		t.Fatal("query failure lost ownership or mutated OS")
	}
	f.queryError = nil
	if err := o.close(); err != nil {
		t.Fatal(err)
	}
}

func TestDesktopRouteValidation(t *testing.T) {
	f := newDesktopRouteFixture()
	o := newDesktopRouteOwner(f)
	for _, cidr := range []string{"not-a-route", "::/0", "::ffff:0.0.0.0/96"} {
		if err := o.add(cidr); err == nil {
			t.Fatalf("accepted %q", cidr)
		}
		if err := o.delete(cidr); err == nil {
			t.Fatalf("accepted deletion of %q", cidr)
		}
	}
	if len(f.operations) != 0 {
		t.Fatal("invalid prefix reached OS")
	}
}

func TestDesktopMissingOwnedRouteReinstalls(t *testing.T) {
	f := newDesktopRouteFixture()
	o := newDesktopRouteOwner(f)
	if err := o.add("10.0.0.0/24"); err != nil {
		t.Fatal(err)
	}
	delete(f.routes, "10.0.0.0/24")
	if err := o.add("10.0.0.0/24"); err != nil {
		t.Fatal(err)
	}
	want := []string{"add 10.0.0.0/24", "add 10.0.0.0/24"}
	if !reflect.DeepEqual(f.operations, want) {
		t.Fatalf("missing route was not restored: %v", f.operations)
	}
	delete(f.routes, "10.0.0.0/24")
	if err := o.delete("10.0.0.0/24"); err != nil {
		t.Fatal(err)
	}
	if len(o.owned) != 0 || len(f.operations) != 2 {
		t.Fatal("missing route deletion touched OS or kept stale ownership")
	}
}
