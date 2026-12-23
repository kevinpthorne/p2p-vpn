package vpn

import (
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net/netip"
)

// inboundPolicy is built from local configuration before tunnel workers start.
// Remote advertisements and client-side route filters cannot expand it.
type inboundPolicy struct {
	virtualIP netip.Addr
	subnets   []netip.Prefix
}

func newInboundPolicy(virtualIP string, subnets []string) (inboundPolicy, error) {
	ip, ok := virtualIPv4(virtualIP)
	if !ok {
		return inboundPolicy{}, fmt.Errorf("invalid local IPv4 address %q", virtualIP)
	}
	policy := inboundPolicy{virtualIP: ip}
	for _, cidr := range subnets {
		prefix, err := parseIPv4Prefix(cidr)
		if err != nil {
			return inboundPolicy{}, fmt.Errorf("invalid local advertised subnet %q: %w", cidr, err)
		}
		policy.subnets = append(policy.subnets, prefix)
	}
	return policy, nil
}

func (p inboundPolicy) allows(packet []byte) bool {
	if len(packet) < 20 || packet[0]>>4 != 4 {
		return false
	}
	headerLen := int(packet[0]&0x0f) * 4
	if headerLen < 20 || headerLen > len(packet) || int(binary.BigEndian.Uint16(packet[2:4])) != len(packet) {
		return false
	}
	// Source routing can make the kernel forward to an address other than the
	// checked destination. Reject it even on hosts that enable source routing.
	for options := packet[20:headerLen]; len(options) > 0; {
		switch options[0] {
		case 0: // End of options.
			options = nil
		case 1: // Single-byte NOP.
			options = options[1:]
		case 131, 137: // Loose / strict source and record route.
			return false
		default:
			if len(options) < 2 || options[1] < 2 || int(options[1]) > len(options) {
				return false
			}
			options = options[options[1]:]
		}
	}
	destination := netip.AddrFrom4([4]byte(packet[16:20]))
	if destination == p.virtualIP {
		return true
	}
	for _, prefix := range p.subnets {
		if prefix.Contains(destination) {
			return true
		}
	}
	return false
}

// Both incoming streams and the readers on outgoing streams must use this path
// before injecting any peer-supplied packet into the local network stack.
func (rt *RoutingTable) readTunnelPackets(r io.Reader, dataKey []byte, tun TunInterface, rxBytes *uint64) {
	for {
		packet, err := ReadFrame(r, dataKey, rxBytes)
		if err != nil {
			return
		}
		if tun == nil || !rt.inboundPolicy.allows(packet) {
			continue
		}
		if _, err := tun.Write(packet); err != nil {
			log.Printf("⚠️ Failed to inject packet to TUN interface: %v", err)
		}
	}
}
