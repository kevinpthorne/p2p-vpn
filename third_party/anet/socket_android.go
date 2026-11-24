package anet

import (
	"net"
	"net/netip"
	"os"
	"strconv"
	"syscall"
	"unsafe"
)

const normalizeSocketZones = true

func socketZone(zone string) (string, error) {
	if zone == "" {
		return zone, nil
	}
	if _, err := strconv.ParseUint(zone, 10, 32); err == nil {
		return zone, nil
	}
	if len(zone) >= syscall.IFNAMSIZ {
		return "", &net.AddrError{Err: "invalid IPv6 interface scope", Addr: zone}
	}
	// SIOCGIFINDEX is a public Android/Linux ioctl. Unlike RTM_GETLINK,
	// this operation is available to Android application UIDs on API 30+.
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return "", os.NewSyscallError("socket", err)
	}
	defer syscall.Close(fd)
	var request ifReq
	copy(request[:], zone)
	if err := ioctl(fd, syscall.SIOCGIFINDEX, unsafe.Pointer(&request[0])); err != nil {
		return "", os.NewSyscallError("SIOCGIFINDEX", err)
	}
	index := *(*int32)(unsafe.Pointer(&request[syscall.IFNAMSIZ]))
	if index <= 0 {
		return "", &net.AddrError{Err: "invalid IPv6 interface scope", Addr: zone}
	}
	return strconv.FormatInt(int64(index), 10), nil
}

// UDPConn keeps the public net.UDPConn methods, including SyscallConn, while
// resolving scopes on per-datagram destinations as well as at bind/dial time.
// Embedding is important: x/net's multicast implementation needs syscall.Conn.
type UDPConn struct{ *net.UDPConn }

func wrapUDP(conn *net.UDPConn) *UDPConn { return &UDPConn{conn} }

func (conn *UDPConn) WriteToUDP(data []byte, addr *net.UDPAddr) (int, error) {
	a, err := udpAddress(addr)
	if err != nil {
		return 0, err
	}
	return conn.UDPConn.WriteToUDP(data, a)
}

func (conn *UDPConn) WriteTo(data []byte, addr net.Addr) (int, error) {
	a, err := SocketAddr(addr)
	if err != nil {
		return 0, err
	}
	return conn.UDPConn.WriteTo(data, a)
}

func (conn *UDPConn) WriteMsgUDP(data, oob []byte, addr *net.UDPAddr) (int, int, error) {
	a, err := udpAddress(addr)
	if err != nil {
		return 0, 0, err
	}
	return conn.UDPConn.WriteMsgUDP(data, oob, a)
}

func socketAddrPort(addr netip.AddrPort) (netip.AddrPort, error) {
	zone, err := socketZone(addr.Addr().Zone())
	if err != nil {
		return netip.AddrPort{}, err
	}
	if zone == addr.Addr().Zone() {
		return addr, nil
	}
	return netip.AddrPortFrom(addr.Addr().WithZone(zone), addr.Port()), nil
}

func (conn *UDPConn) WriteToUDPAddrPort(data []byte, addr netip.AddrPort) (int, error) {
	a, err := socketAddrPort(addr)
	if err != nil {
		return 0, err
	}
	return conn.UDPConn.WriteToUDPAddrPort(data, a)
}

func (conn *UDPConn) WriteMsgUDPAddrPort(data, oob []byte, addr netip.AddrPort) (int, int, error) {
	a, err := socketAddrPort(addr)
	if err != nil {
		return 0, 0, err
	}
	return conn.UDPConn.WriteMsgUDPAddrPort(data, oob, a)
}

type ipConn struct{ *net.IPConn }

func wrapPacket(conn net.PacketConn) net.PacketConn {
	switch conn := conn.(type) {
	case *net.UDPConn:
		return wrapUDP(conn)
	case *net.IPConn:
		return &ipConn{conn}
	default:
		return conn
	}
}

func (conn *ipConn) WriteTo(data []byte, addr net.Addr) (int, error) {
	a, err := SocketAddr(addr)
	if err != nil {
		return 0, err
	}
	return conn.IPConn.WriteTo(data, a)
}

func (conn *ipConn) WriteToIP(data []byte, addr *net.IPAddr) (int, error) {
	if addr == nil {
		return conn.IPConn.WriteToIP(data, nil)
	}
	a, err := SocketAddr(addr)
	if err != nil {
		return 0, err
	}
	return conn.IPConn.WriteToIP(data, a.(*net.IPAddr))
}

func (conn *ipConn) WriteMsgIP(data, oob []byte, addr *net.IPAddr) (int, int, error) {
	if addr == nil {
		return conn.IPConn.WriteMsgIP(data, oob, nil)
	}
	a, err := SocketAddr(addr)
	if err != nil {
		return 0, 0, err
	}
	return conn.IPConn.WriteMsgIP(data, oob, a.(*net.IPAddr))
}
