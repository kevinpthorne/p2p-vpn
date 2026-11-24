//go:build (linux && !android) || (darwin && !ios) || windows

package vpn

import (
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"sync"
)

// desktopRoute identifies the complete, stable routing attributes we install.
// Ownership is never inferred merely from a route using the TUN interface.
type desktopRoute struct {
	cidr     string
	device   string
	gateway  string
	metric   int
	identity string
}

type desktopRouteBackend interface {
	prepareRoute(string) (desktopRoute, error)
	findRoutes(string) ([]desktopRoute, error)
	installRoute(desktopRoute) error
	removeRoute(desktopRoute) error
}

// desktopRouteOwner serializes OS operations, tracks physical route ownership,
// and keeps logical /0 separate from its two physical /1 routes. Failed rollback
// leaves ownership here, even though the logical route was never activated.
type desktopRouteOwner struct {
	mu      sync.Mutex
	backend desktopRouteBackend
	owned   map[string]desktopRoute
	active  map[string][]string
	closed  bool
}

func newDesktopRouteOwner(backend desktopRouteBackend) *desktopRouteOwner {
	return &desktopRouteOwner{backend: backend, owned: make(map[string]desktopRoute), active: make(map[string][]string)}
}

func desktopRouteCIDRs(cidr string) (string, []string, error) {
	ip, network, err := net.ParseCIDR(cidr)
	if err != nil || ip.To4() == nil {
		return "", nil, fmt.Errorf("route %q must be an IPv4 CIDR", cidr)
	}
	canonical := network.String()
	ones, bits := network.Mask.Size()
	if bits != 32 {
		return "", nil, fmt.Errorf("route %q must be an IPv4 CIDR", cidr)
	}
	if ones == 0 {
		return canonical, []string{"0.0.0.0/1", "128.0.0.0/1"}, nil
	}
	return canonical, []string{canonical}, nil
}

func (o *desktopRouteOwner) add(cidr string) error {
	logical, physical, err := desktopRouteCIDRs(cidr)
	if err != nil {
		return err
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.closed {
		return io.ErrClosedPipe
	}
	var added []string
	for _, prefix := range physical {
		if err := o.ensure(prefix); err != nil {
			errs := []error{err}
			for i := len(added) - 1; i >= 0; i-- {
				if !o.referenced(added[i], "") {
					errs = append(errs, o.remove(added[i]))
				}
			}
			return errors.Join(errs...)
		}
		if !o.referenced(prefix, "") {
			added = append(added, prefix)
		}
	}
	o.active[logical] = physical
	return nil
}

func (o *desktopRouteOwner) ensure(cidr string) error {
	want, err := o.backend.prepareRoute(cidr)
	if err != nil {
		return err
	}
	found, err := o.backend.findRoutes(cidr)
	if err != nil {
		return err
	}
	owned, ours := o.owned[cidr]
	if len(found) != 0 {
		if ours && len(found) == 1 && found[0] == owned && owned == want {
			return nil
		}
		return fmt.Errorf("route %s conflicts with an existing route; refusing to replace it", cidr)
	}
	delete(o.owned, cidr) // An externally removed route is no longer ours.
	if err := o.backend.installRoute(want); err != nil {
		return fmt.Errorf("install route %s: %w", cidr, err)
	}
	o.owned[cidr] = want
	return nil
}

func (o *desktopRouteOwner) referenced(cidr, except string) bool {
	for logical, physical := range o.active {
		if logical == except {
			continue
		}
		for _, prefix := range physical {
			if prefix == cidr {
				return true
			}
		}
	}
	return false
}

func (o *desktopRouteOwner) remove(cidr string) error {
	owned, ok := o.owned[cidr]
	if !ok {
		return nil
	}
	found, err := o.backend.findRoutes(cidr)
	if err != nil {
		return err
	}
	if len(found) == 0 {
		delete(o.owned, cidr)
		return nil
	}
	// Even a route on our interface is foreign unless its recorded attributes
	// still match. Do not turn a stale ownership record into a broad delete.
	if len(found) != 1 || found[0] != owned {
		return fmt.Errorf("owned route %s changed; refusing to delete a foreign route", cidr)
	}
	if err := o.backend.removeRoute(owned); err != nil {
		return fmt.Errorf("remove route %s: %w", cidr, err)
	}
	delete(o.owned, cidr)
	return nil
}

func (o *desktopRouteOwner) delete(cidr string) error {
	logical, physical, err := desktopRouteCIDRs(cidr)
	if err != nil {
		return err
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	delete(o.active, logical)
	var errs []error
	for _, prefix := range physical {
		if !o.referenced(prefix, "") {
			errs = append(errs, o.remove(prefix))
		}
	}
	return errors.Join(errs...)
}

func (o *desktopRouteOwner) close() error {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.closed = true
	clear(o.active)
	prefixes := make([]string, 0, len(o.owned))
	for cidr := range o.owned {
		prefixes = append(prefixes, cidr)
	}
	sort.Strings(prefixes)
	var errs []error
	for _, cidr := range prefixes {
		errs = append(errs, o.remove(cidr))
	}
	return errors.Join(errs...)
}
