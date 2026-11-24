package mdns

import (
	"net"
	"testing"
	"time"

	"github.com/pion/logging"
	"github.com/wlynxg/anet"
	"golang.org/x/net/ipv6"
)

// This device-only test exercises x/net's raw sockaddr path, not just address
// conversion. Android must have a multicast-capable IPv6 interface available.
func TestAndroidNamedMulticastScope(t *testing.T) {
	interfaces, err := anet.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	var selected *net.Interface
	for i := range interfaces {
		ifi := &interfaces[i]
		if ifi.Flags&(net.FlagUp|net.FlagMulticast) != net.FlagUp|net.FlagMulticast {
			continue
		}
		addresses, err := anet.InterfaceAddrsByInterface(ifi)
		if err != nil {
			t.Fatal(err)
		}
		for _, address := range addresses {
			if ipnet, ok := address.(*net.IPNet); ok && ipnet.IP.To4() == nil && ipnet.IP.IsLinkLocalUnicast() {
				selected = ifi
				break
			}
		}
		if selected != nil {
			break
		}
	}
	if selected == nil {
		t.Skip("requires a real enabled multicast IPv6 interface")
	}
	receiver, err := anet.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6unspecified})
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()
	receiver6 := ipv6.NewPacketConn(receiver)
	group := net.ParseIP("ff02::fb")
	if err := receiver6.JoinGroup(selected, &net.UDPAddr{IP: group}); err != nil {
		t.Fatal(err)
	}
	if err := receiver.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}

	sender, err := anet.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6unspecified})
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	sender6 := ipv6.NewPacketConn(sender)
	if err := sender6.SetMulticastLoopback(true); err != nil {
		t.Fatal(err)
	}
	packet := ipPacketConn6{name: "scope-regression", conn: sender6, log: logging.NewDefaultLoggerFactory().NewLogger("scope-regression")}
	destination := &net.UDPAddr{IP: group, Port: receiver.LocalAddr().(*net.UDPAddr).Port, Zone: selected.Name}
	payload := []byte("Android named multicast scope regression")
	if _, err := packet.WriteTo(payload, selected, nil, destination); err != nil {
		t.Fatal(err)
	}
	if destination.Zone != selected.Name {
		t.Fatal("multicast sender mutated destination scope")
	}
	buffer := make([]byte, 256)
	n, _, _, err := receiver6.ReadFrom(buffer)
	if err != nil {
		t.Fatal(err)
	}
	if string(buffer[:n]) != string(payload) {
		t.Fatalf("received %q", buffer[:n])
	}
}
