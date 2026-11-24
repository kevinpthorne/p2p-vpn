package anet

import (
	"net"
	"strings"
)

// SocketAddr resolves an IPv6 interface-name scope to a numeric scope on Android.
// Numeric scopes are supported by both net and x/net without private zone caches.
// The caller's address is never mutated. Other platforms retain net's behavior.
func SocketAddr(addr net.Addr) (net.Addr, error) {
	if !normalizeSocketZones || addr == nil {
		return addr, nil
	}
	switch a := addr.(type) {
	case *net.UDPAddr:
		if a == nil {
			return addr, nil
		}
		zone, err := socketZone(a.Zone)
		if err != nil {
			return nil, err
		}
		if zone == a.Zone {
			return addr, nil
		}
		copy := *a
		copy.Zone = zone
		return &copy, nil
	case *net.TCPAddr:
		if a == nil {
			return addr, nil
		}
		zone, err := socketZone(a.Zone)
		if err != nil {
			return nil, err
		}
		if zone == a.Zone {
			return addr, nil
		}
		copy := *a
		copy.Zone = zone
		return &copy, nil
	case *net.IPAddr:
		if a == nil {
			return addr, nil
		}
		zone, err := socketZone(a.Zone)
		if err != nil {
			return nil, err
		}
		if zone == a.Zone {
			return addr, nil
		}
		copy := *a
		copy.Zone = zone
		return &copy, nil
	default:
		return addr, nil
	}
}

func socketAddress(network, address string) (string, error) {
	if !normalizeSocketZones || !strings.Contains(address, "%") {
		return address, nil
	}
	var host, port string
	switch {
	case strings.HasPrefix(network, "tcp"), strings.HasPrefix(network, "udp"):
		var err error
		host, port, err = net.SplitHostPort(address)
		if err != nil {
			return "", err
		}
	case strings.HasPrefix(network, "ip"):
		host = address
	default:
		return address, nil
	}
	i := strings.LastIndexByte(host, '%')
	if i < 0 {
		return address, nil
	}
	zone, err := socketZone(host[i+1:])
	if err != nil {
		return "", err
	}
	if zone == host[i+1:] {
		return address, nil
	}
	host = host[:i+1] + zone
	if strings.HasPrefix(network, "ip") {
		return host, nil
	}
	return net.JoinHostPort(host, port), nil
}

func udpAddress(addr *net.UDPAddr) (*net.UDPAddr, error) {
	if addr == nil {
		return nil, nil
	}
	a, err := SocketAddr(addr)
	if err != nil {
		return nil, err
	}
	return a.(*net.UDPAddr), nil
}

func tcpAddress(addr *net.TCPAddr) (*net.TCPAddr, error) {
	if addr == nil {
		return nil, nil
	}
	a, err := SocketAddr(addr)
	if err != nil {
		return nil, err
	}
	return a.(*net.TCPAddr), nil
}

func ListenUDP(network string, addr *net.UDPAddr) (*UDPConn, error) {
	a, err := udpAddress(addr)
	if err != nil {
		return nil, err
	}
	conn, err := net.ListenUDP(network, a)
	if err != nil {
		return nil, err
	}
	return wrapUDP(conn), nil
}

func DialUDP(network string, local, remote *net.UDPAddr) (*UDPConn, error) {
	l, err := udpAddress(local)
	if err != nil {
		return nil, err
	}
	r, err := udpAddress(remote)
	if err != nil {
		return nil, err
	}
	conn, err := net.DialUDP(network, l, r)
	if err != nil {
		return nil, err
	}
	return wrapUDP(conn), nil
}

func ListenTCP(network string, addr *net.TCPAddr) (*net.TCPListener, error) {
	a, err := tcpAddress(addr)
	if err != nil {
		return nil, err
	}
	return net.ListenTCP(network, a)
}

func DialTCP(network string, local, remote *net.TCPAddr) (*net.TCPConn, error) {
	l, err := tcpAddress(local)
	if err != nil {
		return nil, err
	}
	r, err := tcpAddress(remote)
	if err != nil {
		return nil, err
	}
	return net.DialTCP(network, l, r)
}

func ListenPacket(network, address string) (net.PacketConn, error) {
	a, err := socketAddress(network, address)
	if err != nil {
		return nil, err
	}
	conn, err := net.ListenPacket(network, a)
	if err != nil {
		return nil, err
	}
	return wrapPacket(conn), nil
}

func Dial(network, address string) (net.Conn, error) {
	return DialWithDialer(nil, network, address)
}

func DialWithDialer(dialer *net.Dialer, network, address string) (net.Conn, error) {
	a, err := socketAddress(network, address)
	if err != nil {
		return nil, err
	}
	if dialer == nil {
		return net.Dial(network, a)
	}
	if !normalizeSocketZones || dialer.LocalAddr == nil {
		return dialer.Dial(network, a)
	}
	local, err := SocketAddr(dialer.LocalAddr)
	if err != nil {
		return nil, err
	}
	if local == dialer.LocalAddr {
		return dialer.Dial(network, a)
	}
	copy := *dialer
	copy.LocalAddr = local
	return copy.Dial(network, a)
}

func ResolveUDPAddr(network, address string) (*net.UDPAddr, error) {
	a, err := socketAddress(network, address)
	if err != nil {
		return nil, err
	}
	return net.ResolveUDPAddr(network, a)
}

func ResolveTCPAddr(network, address string) (*net.TCPAddr, error) {
	a, err := socketAddress(network, address)
	if err != nil {
		return nil, err
	}
	return net.ResolveTCPAddr(network, a)
}

func ResolveIPAddr(network, address string) (*net.IPAddr, error) {
	a, err := socketAddress(network, address)
	if err != nil {
		return nil, err
	}
	return net.ResolveIPAddr(network, a)
}
