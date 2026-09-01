package vpn

import (
	"encoding/binary"
	"net"
)

func MakeMockUDPPacket(srcIP, destIP net.IP, payload []byte) []byte {
	totalLen := 20 + 8 + len(payload)
	pkt := make([]byte, totalLen)

	// IP Header
	pkt[0] = 0x45
	pkt[1] = 0x00
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	binary.BigEndian.PutUint16(pkt[4:6], 0)
	binary.BigEndian.PutUint16(pkt[6:8], 0x4000)
	pkt[8] = 64
	pkt[9] = 17 // UDP
	copy(pkt[12:16], srcIP.To4())
	copy(pkt[16:20], destIP.To4())

	// UDP Header
	binary.BigEndian.PutUint16(pkt[20:22], 12345) // Src Port
	binary.BigEndian.PutUint16(pkt[22:24], 9999)  // Dest Port
	binary.BigEndian.PutUint16(pkt[24:26], uint16(8+len(payload)))
	binary.BigEndian.PutUint16(pkt[26:28], 0)

	// Payload
	copy(pkt[28:], payload)

	return pkt
}
