package vpn

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/miekg/dns"
	ma "github.com/multiformats/go-multiaddr"
)

func newProtectedTransportTestHost(t *testing.T, listen string, options *HostNetworkOptions, extra ...libp2p.Option) host.Host {
	t.Helper()
	opts, finish, err := hostTransportOptions(options)
	if err != nil {
		t.Fatal(err)
	}
	opts = append(opts, libp2p.DisableRelay())
	if listen == "" {
		opts = append(opts, libp2p.NoListenAddrs)
	} else {
		opts = append(opts, libp2p.ListenAddrStrings(listen))
	}
	opts = append(opts, extra...)
	h, err := libp2p.New(opts...)
	protectionErr := finish()
	if err != nil || protectionErr != nil {
		if h != nil {
			_ = h.Close()
		}
		t.Fatal(errors.Join(err, protectionErr))
	}
	t.Cleanup(func() { _ = h.Close() })
	return h
}

// These tests establish encrypted, multiplexed connections and exchange stream
// bytes over actual loopback sockets, not a stub transport or upgrader.
func TestProtectedHostTCPAndQUIC(t *testing.T) {
	for _, tc := range []struct {
		name, listen, network string
	}{
		{"TCP", "/ip4/127.0.0.1/tcp/0", "tcp"},
		{"QUIC", "/ip4/127.0.0.1/udp/0/quic-v1", "udp"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var serverCalls, clientCalls atomic.Int64
			count := func(counter *atomic.Int64) func(string, string, syscall.RawConn) error {
				return func(network, address string, c syscall.RawConn) error {
					if !strings.HasPrefix(network, tc.network) {
						return fmt.Errorf("unexpected transport socket %s %s", network, address)
					}
					if err := c.Control(func(uintptr) { counter.Add(1) }); err != nil {
						return err
					}
					return nil
				}
			}
			server := newProtectedTransportTestHost(t, tc.listen, &HostNetworkOptions{SocketControl: count(&serverCalls)})
			listenerCalls := serverCalls.Load()
			if listenerCalls == 0 {
				t.Fatal("listener was not protected")
			}
			client := newProtectedTransportTestHost(t, "", &HostNetworkOptions{SocketControl: count(&clientCalls)})
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			info := peer.AddrInfo{ID: server.ID(), Addrs: server.Addrs()}
			exchangeProtectedTestStream(t, ctx, client, server, info)
			if clientCalls.Load() == 0 {
				t.Fatal("outbound socket was not protected")
			}
			if tc.network == "tcp" && serverCalls.Load() <= listenerCalls {
				t.Fatal("accepted TCP socket was not protected before upgrade")
			}
			for _, conn := range client.Network().ConnsToPeer(server.ID()) {
				addr := conn.RemoteMultiaddr().String()
				if tc.network == "tcp" && !strings.Contains(addr, "/tcp/") || tc.network == "udp" && !strings.Contains(addr, "/quic-v1") {
					t.Fatalf("connection used wrong transport: %s", addr)
				}
			}
		})
	}
}

func exchangeProtectedTestStream(t *testing.T, ctx context.Context, client, server host.Host, info peer.AddrInfo) {
	t.Helper()
	const pid = protocol.ID("/p2p-vpn/protection-test/1")
	payload := []byte("protected underlay payload")
	serverDone := make(chan error, 1)
	server.SetStreamHandler(pid, func(stream network.Stream) {
		defer stream.Close()
		_ = stream.SetDeadline(time.Now().Add(10 * time.Second))
		buf := make([]byte, len(payload))
		_, err := io.ReadFull(stream, buf)
		if err == nil && string(buf) != string(payload) {
			err = fmt.Errorf("server received %q", buf)
		}
		if err == nil {
			_, err = stream.Write(buf)
		}
		serverDone <- err
	})
	if err := client.Connect(ctx, info); err != nil {
		t.Fatal(err)
	}
	stream, err := client.NewStream(ctx, server.ID(), pid)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	_ = stream.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := stream.Write(payload); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, len(payload))
	if _, err := io.ReadFull(stream, reply); err != nil {
		t.Fatal(err)
	}
	if string(reply) != string(payload) {
		t.Fatalf("client received %q", reply)
	}
	select {
	case err := <-serverDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}

func TestProtectedHostRejectsPartialListenerProtectionFailure(t *testing.T) {
	key, _, err := crypto.GenerateEd25519Key(nil)
	if err != nil {
		t.Fatal(err)
	}
	denied := errors.New("platform rejected TCP protection")
	var udpCalls atomic.Int64
	options := &HostNetworkOptions{SocketControl: func(network, _ string, _ syscall.RawConn) error {
		if strings.HasPrefix(network, "tcp") {
			return denied
		}
		udpCalls.Add(1)
		return nil
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	h, d, err := MakeHost(ctx, "relay", key, nil, 0, "protection-failure", nil, 0, 0, 0, 0, 0, 0, "", options, nil)
	if h != nil {
		defer h.Close()
	}
	if d != nil {
		defer d.Close()
	}
	if !errors.Is(err, denied) || h != nil || d != nil {
		t.Fatalf("partial listener failure returned host=%v DHT=%v error=%v", h, d, err)
	}
	if udpCalls.Load() == 0 {
		t.Fatal("test did not exercise a successful alternate QUIC listener")
	}
}

func TestProtectedHostRejectsDialAndAcceptedSocket(t *testing.T) {
	for _, direction := range []string{"dial", "accept"} {
		t.Run(direction, func(t *testing.T) {
			denied := errors.New("platform rejected connected socket")
			var rejections atomic.Int64
			control := func(_ string, address string, _ syscall.RawConn) error {
				if strings.HasSuffix(address, ":0") {
					return nil // The server listener is permitted, not its accepted sockets.
				}
				rejections.Add(1)
				return denied
			}
			var serverOptions, clientOptions *HostNetworkOptions
			if direction == "accept" {
				serverOptions = &HostNetworkOptions{SocketControl: control}
			} else {
				clientOptions = &HostNetworkOptions{SocketControl: control}
			}
			server := newProtectedTransportTestHost(t, "/ip4/127.0.0.1/tcp/0", serverOptions)
			client := newProtectedTransportTestHost(t, "", clientOptions)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			err := client.Connect(ctx, peer.AddrInfo{ID: server.ID(), Addrs: server.Addrs()})
			if err == nil || rejections.Load() == 0 || len(client.Network().ConnsToPeer(server.ID())) != 0 {
				t.Fatalf("unprotected %s connected: rejections=%d error=%v", direction, rejections.Load(), err)
			}
			if direction == "dial" && !errors.Is(err, denied) {
				t.Fatalf("socket protection error not propagated: %v", err)
			}
		})
	}
}

func TestProtectedHostUsesPrivateDNSResolver(t *testing.T) {
	packetConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mux := dns.NewServeMux()
	mux.HandleFunc(".", func(w dns.ResponseWriter, request *dns.Msg) {
		reply := new(dns.Msg)
		reply.SetReply(request)
		reply.Authoritative = true
		for _, q := range request.Question {
			if q.Qtype == dns.TypeA {
				reply.Answer = append(reply.Answer, &dns.A{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 1}, A: net.IPv4(127, 0, 0, 1)})
			}
		}
		_ = w.WriteMsg(reply)
	})
	dnsServer := &dns.Server{PacketConn: packetConn, Handler: mux}
	dnsDone := make(chan error, 1)
	go func() { dnsDone <- dnsServer.ActivateAndServe() }()
	t.Cleanup(func() {
		_ = dnsServer.Shutdown()
		_ = packetConn.Close()
		<-dnsDone
	})
	var dnsSockets atomic.Int64
	resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		dialer := net.Dialer{Control: func(_ string, _ string, raw syscall.RawConn) error {
			return raw.Control(func(uintptr) { dnsSockets.Add(1) })
		}}
		return dialer.DialContext(ctx, network, packetConn.LocalAddr().String())
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ips, err := resolver.LookupIPAddr(ctx, "protected-vpn.test")
	if err != nil || len(ips) == 0 || !ips[0].IP.IsLoopback() {
		t.Fatalf("protected resolver lookup: %v %v", ips, err)
	}
	before := dnsSockets.Load()
	if before == 0 {
		t.Fatal("DNS socket was not protected")
	}
	server := newProtectedTransportTestHost(t, "/ip4/127.0.0.1/tcp/0", nil)
	client := newProtectedTransportTestHost(t, "", &HostNetworkOptions{Resolver: resolver})
	port, err := server.Addrs()[0].ValueForProtocol(ma.P_TCP)
	if err != nil {
		t.Fatal(err)
	}
	address, err := ma.NewMultiaddr("/dns4/protected-vpn.test/tcp/" + port)
	if err != nil {
		t.Fatal(err)
	}
	exchangeProtectedTestStream(t, ctx, client, server, peer.AddrInfo{ID: server.ID(), Addrs: []ma.Multiaddr{address}})
	if dnsSockets.Load() <= before {
		t.Fatal("multiaddr DNS resolution bypassed the supplied protected resolver")
	}
}

func TestProtectedAuxiliaryQUICHost(t *testing.T) {
	// Reproduce the pinned libp2p AutoNAT config's omission of QUICReuse:
	// the inherited transport must not use the injected default UDP factory.
	omitQUICReuse := func(cfg *libp2p.Config) error {
		cfg.QUICReuse = nil
		return nil
	}
	var serverSockets, clientSockets atomic.Int64
	count := func(counter *atomic.Int64) *HostNetworkOptions {
		return &HostNetworkOptions{SocketControl: func(network, _ string, raw syscall.RawConn) error {
			if !strings.HasPrefix(network, "udp") {
				return fmt.Errorf("unexpected auxiliary socket network %s", network)
			}
			return raw.Control(func(uintptr) { counter.Add(1) })
		}}
	}
	server := newProtectedTransportTestHost(t, "/ip4/127.0.0.1/udp/0/quic-v1", count(&serverSockets), omitQUICReuse)
	client := newProtectedTransportTestHost(t, "", count(&clientSockets), omitQUICReuse)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	exchangeProtectedTestStream(t, ctx, client, server, peer.AddrInfo{ID: server.ID(), Addrs: server.Addrs()})
	if serverSockets.Load() == 0 || clientSockets.Load() == 0 {
		t.Fatalf("auxiliary QUIC bypassed protection: listener=%d dial=%d", serverSockets.Load(), clientSockets.Load())
	}
}

func TestMakeHostProtectedLoopbackListeners(t *testing.T) {
	key, _, err := crypto.GenerateEd25519Key(nil)
	if err != nil {
		t.Fatal(err)
	}
	var tcpSockets, udpSockets atomic.Int64
	options := &HostNetworkOptions{
		ListenIP: "127.0.0.1",
		SocketControl: func(network, _ string, raw syscall.RawConn) error {
			return raw.Control(func(uintptr) {
				if strings.HasPrefix(network, "tcp") {
					tcpSockets.Add(1)
				} else if strings.HasPrefix(network, "udp") {
					udpSockets.Add(1)
				}
			})
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	server, d, err := MakeHost(ctx, "relay", key, nil, 0, "protected-loopback", nil, 0, 0, 0, 0, 0, 0, "", options, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = d.Close()
		_ = server.Close()
	})
	if tcpSockets.Load() == 0 || udpSockets.Load() == 0 {
		t.Fatalf("missing protected loopback listeners: TCP=%d UDP=%d", tcpSockets.Load(), udpSockets.Load())
	}
	for _, address := range server.Addrs() {
		ip, err := address.ValueForProtocol(ma.P_IP4)
		if err != nil || ip != "127.0.0.1" {
			t.Fatalf("advertised address escaped explicit listen IP: %s", address)
		}
	}
	for _, name := range []string{"TCP", "QUIC"} {
		t.Run(name, func(t *testing.T) {
			var addresses []ma.Multiaddr
			for _, address := range server.Addrs() {
				if name == "TCP" && strings.Contains(address.String(), "/tcp/") || name == "QUIC" && strings.Contains(address.String(), "/quic-v1") {
					addresses = append(addresses, address)
				}
			}
			if len(addresses) == 0 {
				t.Fatal("no loopback transport address")
			}
			client := newProtectedTransportTestHost(t, "", nil)
			exchangeProtectedTestStream(t, ctx, client, server, peer.AddrInfo{ID: server.ID(), Addrs: addresses})
		})
	}
}
