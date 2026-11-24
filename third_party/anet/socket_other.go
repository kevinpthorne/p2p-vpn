//go:build !android

package anet

import "net"

const normalizeSocketZones = false

// Non-Android builds retain the exact standard-library connection type and do
// not allocate socket wrappers or perform additional interface lookups.
type UDPConn = net.UDPConn

func socketZone(zone string) (string, error)        { return zone, nil }
func wrapUDP(conn *net.UDPConn) *UDPConn            { return conn }
func wrapPacket(conn net.PacketConn) net.PacketConn { return conn }
