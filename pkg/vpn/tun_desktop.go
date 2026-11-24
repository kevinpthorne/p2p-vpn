//go:build (linux && !android) || (darwin && !ios) || windows

package vpn

import (
	"errors"
	"fmt"
	"net"
	"sync"

	"github.com/songgao/water"
)

// RealTun wraps the desktop water interface. Mobile platforms supply a CustomTun.
type RealTun struct {
	ifce           *water.Interface
	routesOnce     sync.Once
	routes         *desktopRouteOwner
	lifecycleMu    sync.Mutex
	networkOptions *HostNetworkOptions
	closeUnderlay  func() error
	closed         bool
	closeOnce      sync.Once
	closeErr       error
}

func NewRealTun(ipCIDR string) (TunInterface, error) {
	ip, _, err := net.ParseCIDR(ipCIDR)
	if err != nil {
		return nil, fmt.Errorf("invalid TUN CIDR %q: %w", ipCIDR, err)
	}
	if ip.To4() == nil {
		return nil, fmt.Errorf("TUN CIDR %q must be IPv4", ipCIDR)
	}
	ifce, err := water.New(realTunConfig(ipCIDR))
	if err != nil {
		return nil, err
	}
	return &RealTun{ifce: ifce}, nil
}

func (r *RealTun) Read(p []byte) (int, error) {
	return r.ifce.Read(p)
}

func (r *RealTun) Write(p []byte) (int, error) {
	return r.ifce.Write(p)
}

func (r *RealTun) Close() error {
	r.closeOnce.Do(func() {
		r.lifecycleMu.Lock()
		defer r.lifecycleMu.Unlock()
		r.closed = true
		routeErr := r.routeOwner().close()
		tunErr := r.ifce.Close()
		var underlayErr error
		if r.closeUnderlay != nil {
			// Either route removal or device retirement must have stopped
			// capture before protected sockets may lose their scoped default.
			if routeErr != nil && tunErr != nil {
				underlayErr = fmt.Errorf("retaining protected underlay: TUN and owned route cleanup both failed")
			} else {
				underlayErr = r.closeUnderlay()
			}
		}
		r.closeErr = errors.Join(routeErr, tunErr, underlayErr)
	})
	return r.closeErr
}

func (r *RealTun) Name() string {
	return r.ifce.Name()
}

func (r *RealTun) routeOwner() *desktopRouteOwner {
	r.routesOnce.Do(func() { r.routes = newDesktopRouteOwner(r) })
	return r.routes
}

func (r *RealTun) AddRoute(cidr string) error {
	return r.routeOwner().add(cidr)
}

func (r *RealTun) DeleteRoute(cidr string) error {
	return r.routeOwner().delete(cidr)
}
