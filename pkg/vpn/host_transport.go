package vpn

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"syscall"

	"github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/connmgr"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/pnet"
	"github.com/libp2p/go-libp2p/core/transport"
	"github.com/libp2p/go-libp2p/p2p/net/swarm"
	quic "github.com/libp2p/go-libp2p/p2p/transport/quic"
	"github.com/libp2p/go-libp2p/p2p/transport/quicreuse"
	"github.com/libp2p/go-libp2p/p2p/transport/tcp"
	netroute "github.com/libp2p/go-netroute"
	ma "github.com/multiformats/go-multiaddr"
	madns "github.com/multiformats/go-multiaddr-dns"
	manet "github.com/multiformats/go-multiaddr/net"
	quicgo "github.com/quic-go/quic-go"
	"go.uber.org/fx"
)

// hostTransportOptions deliberately installs only TCP and QUIC. Adding a libp2p
// default transport here could bypass native VPN protection. Resolver, when
// supplied, is already configured by the platform (including its DNS dialer).
// Nothing in this path changes process-global DNS or resolver state.
func hostTransportOptions(options *HostNetworkOptions) ([]libp2p.Option, func() error, error) {
	var control func(string, string, syscall.RawConn) error
	var resolver *net.Resolver
	if options != nil {
		control = options.SocketControl
		resolver = options.Resolver
	}

	// libp2p tolerates partial listener failure. A protection failure must instead
	// fail startup even if another transport happened to listen successfully.
	var mu sync.Mutex
	initializing := true
	var startupError error
	if control != nil {
		protect := control
		control = func(network, address string, c syscall.RawConn) error {
			err := protect(network, address, c)
			if err != nil {
				mu.Lock()
				if initializing {
					startupError = errors.Join(startupError, err)
				}
				mu.Unlock()
			}
			return err
		}
	}
	finish := func() error {
		mu.Lock()
		defer mu.Unlock()
		initializing = false
		return startupError
	}

	if resolver == nil && control != nil {
		resolver = &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
				dialer := net.Dialer{Control: control}
				return dialer.DialContext(ctx, network, address)
			},
		}
	}
	newTCP := func(upgrader transport.Upgrader, rcmgr network.ResourceManager) (transport.Transport, error) {
		dialer := &net.Dialer{Control: control, Resolver: resolver}
		base, err := tcp.NewTCPTransport(upgrader, rcmgr, nil,
			tcp.DisableReuseport(),
			tcp.WithDialerForAddr(func(ma.Multiaddr) (tcp.ContextDialer, error) { return dialer, nil }),
		)
		if err != nil {
			return nil, err
		}
		return &protectedTCPTransport{TcpTransport: base, upgrader: upgrader, control: control}, nil
	}
	listenUDP := func(network string, address *net.UDPAddr) (net.PacketConn, error) {
		lc := net.ListenConfig{Control: control}
		conn, err := lc.ListenPacket(context.Background(), network, address.String())
		if err != nil {
			return nil, err
		}
		// QUIC needs the real UDPConn for packet-info, ECN, and buffer support;
		// do not hide it behind a PacketConn wrapper.
		if _, ok := conn.(*net.UDPConn); !ok {
			return nil, errors.Join(fmt.Errorf("protected QUIC listener is %T, not *net.UDPConn", conn), conn.Close())
		}
		return conn, nil
	}
	reuseOptions := []quicreuse.Option{
		quicreuse.OverrideListenUDP(listenUDP),
		quicreuse.OverrideSourceIPSelector(newQUICSourceIPSelector),
	}
	// libp2p's AutoNAT auxiliary hosts inherit Transports but not QUICReuse.
	// Recognize our manager explicitly, and construct another protected manager
	// for those hosts instead of using their unprotected default UDP factory.
	var managersMu sync.Mutex
	managers := make(map[*quicreuse.ConnManager]struct{})
	newManager := func(resetKey quicgo.StatelessResetKey, tokenKey quicgo.TokenGeneratorKey, lifecycle fx.Lifecycle, opts ...quicreuse.Option) (*quicreuse.ConnManager, error) {
		manager, err := quicreuse.NewConnManager(resetKey, tokenKey, opts...)
		if err != nil {
			return nil, err
		}
		managersMu.Lock()
		managers[manager] = struct{}{}
		managersMu.Unlock()
		lifecycle.Append(fx.Hook{OnStop: func(context.Context) error {
			managersMu.Lock()
			delete(managers, manager)
			managersMu.Unlock()
			return manager.Close()
		}})
		return manager, nil
	}
	newQUIC := func(key crypto.PrivKey, manager *quicreuse.ConnManager, psk pnet.PSK, gater connmgr.ConnectionGater, rcmgr network.ResourceManager, resetKey quicgo.StatelessResetKey, tokenKey quicgo.TokenGeneratorKey, lifecycle fx.Lifecycle) (transport.Transport, error) {
		managersMu.Lock()
		_, protected := managers[manager]
		managersMu.Unlock()
		if !protected {
			var err error
			manager, err = newManager(resetKey, tokenKey, lifecycle, reuseOptions...)
			if err != nil {
				return nil, err
			}
		}
		return quic.NewTransport(key, manager, psk, gater, rcmgr)
	}
	opts := []libp2p.Option{
		libp2p.NoTransports,
		libp2p.Transport(newTCP),
		libp2p.Transport(newQUIC),
		libp2p.QUICReuse(newManager, reuseOptions...),
	}
	if resolver != nil {
		dns, err := madns.NewResolver(madns.WithDefaultResolver(resolver))
		if err != nil {
			return nil, nil, err
		}
		opts = append(opts, libp2p.MultiaddrResolver(swarm.ResolverFromMaDNS{Resolver: dns}))
	}
	return opts, finish, nil
}

// Route-cache discovery is optional for QUIC port selection, not socket
// protection. libp2p 0.45 returns a nonnil selector with a nil router when
// Android denies netlink; the first outgoing QUIC dial then panics. Return no
// selector on discovery failure so reuse keeps its protected wildcard listener.
func newQUICSourceIPSelector() (quicreuse.SourceIPSelector, error) {
	router, err := netroute.New()
	if err != nil {
		return nil, err
	}
	return &quicSourceIPSelector{router: router}, nil
}

type quicSourceIPSelector struct {
	router netroute.Router
}

func (s *quicSourceIPSelector) PreferredSourceIPForDestination(destination *net.UDPAddr) (net.IP, error) {
	_, _, source, err := s.router.Route(destination.IP)
	return source, err
}

// Embedding preserves TCP's dial updates, protocol matching, and other transport
// behavior. Only listening differs: shared/reuseport listeners cannot bypass the
// platform's pre-bind socket control.
type protectedTCPTransport struct {
	*tcp.TcpTransport
	upgrader transport.Upgrader
	control  func(string, string, syscall.RawConn) error
}

func (t *protectedTCPTransport) Listen(address ma.Multiaddr) (transport.Listener, error) {
	network, host, err := manet.DialArgs(address)
	if err != nil {
		return nil, err
	}
	lc := net.ListenConfig{Control: t.control}
	listener, err := lc.Listen(context.Background(), network, host)
	if err != nil {
		return nil, err
	}
	mal, err := manet.WrapNetListener(&protectedTCPListener{Listener: listener, control: t.control})
	if err != nil {
		return nil, errors.Join(err, listener.Close())
	}
	return t.upgrader.UpgradeGatedMaListener(t, t.upgrader.GateMaListener(mal)), nil
}

type protectedTCPListener struct {
	net.Listener
	control func(string, string, syscall.RawConn) error
}

func (l *protectedTCPListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	// Accepted descriptors need their own protection before any upgrade I/O;
	// Android's protect() in particular is not inherited from a listener.
	if l.control != nil {
		socket, ok := conn.(syscall.Conn)
		if !ok {
			return nil, errors.Join(fmt.Errorf("accepted TCP socket %T has no raw descriptor", conn), conn.Close())
		}
		raw, err := socket.SyscallConn()
		if err == nil {
			network := "tcp6"
			if addr, ok := conn.RemoteAddr().(*net.TCPAddr); ok && addr.IP.To4() != nil {
				network = "tcp4"
			}
			err = l.control(network, conn.RemoteAddr().String(), raw)
		}
		if err != nil {
			return nil, errors.Join(err, conn.Close())
		}
	}
	return conn, nil
}
