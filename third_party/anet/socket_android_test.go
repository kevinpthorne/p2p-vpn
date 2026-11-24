package anet

import (
	"net"
	"strconv"
	"testing"
	"time"
)

func TestAndroidNamedScopes(t *testing.T) {
	interfaces, err := Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	var loopback *net.Interface
	for i := range interfaces {
		if interfaces[i].Flags&net.FlagLoopback != 0 {
			loopback = &interfaces[i]
			break
		}
	}
	if loopback == nil {
		t.Fatal("Android returned no loopback interface")
	}
	zone := strconv.Itoa(loopback.Index)
	original := &net.UDPAddr{IP: net.ParseIP("fe80::1"), Port: 1234, Zone: loopback.Name}
	resolved, err := SocketAddr(original)
	if err != nil {
		t.Fatal(err)
	}
	if resolved.(*net.UDPAddr).Zone != zone {
		t.Fatalf("scope = %q, want %q", resolved.(*net.UDPAddr).Zone, zone)
	}
	if original.Zone != loopback.Name {
		t.Fatal("normalization mutated the caller's address")
	}
	for _, network := range []string{"udp6", "tcp6"} {
		got, err := socketAddress(network, net.JoinHostPort("fe80::1%"+loopback.Name, "1234"))
		if err != nil {
			t.Fatal(err)
		}
		want := net.JoinHostPort("fe80::1%"+zone, "1234")
		if got != want {
			t.Fatalf("%s address = %s, want %s", network, got, want)
		}
	}
	if _, err := SocketAddr(&net.IPAddr{IP: net.ParseIP("fe80::1"), Zone: "p2p-missing-if"}); err == nil {
		t.Fatal("unknown interface scope was silently accepted")
	}

	receiver, err := ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback, Zone: loopback.Name})
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()
	sender, err := ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback, Zone: loopback.Name})
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	destination := *receiver.LocalAddr().(*net.UDPAddr)
	destination.Zone = loopback.Name
	if err := receiver.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	payload := []byte("named Android IPv6 scope")
	if _, err := sender.WriteToUDP(payload, &destination); err != nil {
		t.Fatal(err)
	}
	buffer := make([]byte, 128)
	n, _, err := receiver.ReadFromUDP(buffer)
	if err != nil {
		t.Fatal(err)
	}
	if string(buffer[:n]) != string(payload) {
		t.Fatalf("received %q", buffer[:n])
	}
}
