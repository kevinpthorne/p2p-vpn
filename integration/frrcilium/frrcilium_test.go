//go:build integration

package frrcilium

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestFRRCiliumOverVPN owns two real kind clusters and every Docker resource it
// creates. Existing clusters and contexts stay untouched; routing and forwarding
// changes are confined to the owned kind nodes, with no VPN subnet advertisements.
func TestFRRCiliumOverVPN(t *testing.T) {
	l := newLab(t)
	if !t.Run("setup", func(t *testing.T) { l.t = t; l.prerequisites(); l.build(); l.infrastructure() }) {
		return
	}
	l.t = t
	if !t.Run("control-plane", func(t *testing.T) {
		l.t = t
		for _, c := range l.clusters {
			l.waitBGP(c)
			l.workloads(c)
		}
		for i, c := range l.clusters {
			remote := l.clusters[1-i]
			l.waitRoutes(c, remote)
			l.ping(c, remote)
			l.assertNoAdvertisements(c)
		}
	}) {
		return
	}
	l.t = t
	if !t.Run("traffic-and-policy", func(t *testing.T) {
		l.t = t
		for i, c := range l.clusters {
			remote := l.clusters[1-i]
			l.packetPath(c, remote)
			l.probe(c, remote, "udp")
			l.probe(c, remote, "mtu")
			l.policyDrop(c, remote)
		}
	}) {
		return
	}
	l.t = t
	if l.externalChart != "" {
		if !t.Run("managed-network-restarts", func(t *testing.T) {
			l.t = t
			l.gatewayRestarts(l.clusters[0])
		}) {
			return
		}
		l.t = t
	}
	t.Run("withdraw-and-recover", func(t *testing.T) {
		l.t = t
		a, b := l.clusters[0], l.clusters[1]
		l.bgpShutdown(a, b, true)
		for _, pair := range [][2]*cluster{{a, b}, {b, a}} {
			local, remote := pair[0], pair[1]
			l.poll("remote FIB withdrawal "+local.side, 45*time.Second, func() (bool, string) {
				raw, err := l.try(10*time.Second, nil, "kubectl", l.kubeargs(local, "-n", namespace, "exec", "p2p-vpn-0", "-c", "p2p-vpn", "--", "ip", "-j", "route", "show", remote.prefix)...)
				if err != nil {
					return false, err.Error()
				}
				routes := decode[[]fibRoute](l.t, raw)
				return len(routes) == 0, string(raw)
			})
			l.expectHTTPFailure(local, remote)
			l.ping(local, remote)
		}
		l.bgpShutdown(a, b, false)
		for _, pair := range [][2]*cluster{{a, b}, {b, a}} {
			local, remote := pair[0], pair[1]
			l.waitBGP(local)
			l.waitRoutes(local, remote)
			l.probe(local, remote, "http")
			l.assertNoAdvertisements(local)
		}
	})
	l.t = t
}

type bgpSummary struct {
	Peers map[string]struct {
		State  string `json:"state"`
		PfxRcd int    `json:"pfxRcd"`
	} `json:"peers"`
}
type bgpPath struct {
	Valid  bool `json:"valid"`
	ASPath struct {
		String string `json:"string"`
	} `json:"aspath"`
	BestPath struct {
		Overall bool `json:"overall"`
	} `json:"bestpath"`
	NextHops []struct {
		IP   string `json:"ip"`
		Used bool   `json:"used"`
	} `json:"nexthops"`
	Peer struct {
		PeerID   string `json:"peerId"`
		RouterID string `json:"routerId"`
	} `json:"peer"`
}
type prefixState struct {
	Prefix string    `json:"prefix"`
	Paths  []bgpPath `json:"paths"`
}
type fibRoute struct {
	Dst      string `json:"dst"`
	Gateway  string `json:"gateway"`
	Dev      string `json:"dev"`
	Protocol string `json:"protocol"`
	NextHops []struct {
		Gateway string `json:"gateway"`
		Dev     string `json:"dev"`
	} `json:"nexthops"`
}

func (l *lab) frr(c *cluster, command string) []byte { return l.exec(c, "frr", "vtysh", "-c", command) }
func (l *lab) waitBGP(c *cluster) {
	remote := l.clusters[0]
	if remote == c {
		remote = l.clusters[1]
	}
	l.poll("actual local Cilium and cross-FRR sessions "+c.side, 2*time.Minute, func() (bool, string) {
		raw, err := l.try(10*time.Second, nil, "kubectl", l.kubeargs(c, "-n", namespace, "exec", "p2p-vpn-0", "-c", "frr", "--", "vtysh", "-c", "show bgp ipv4 unicast summary json")...)
		if err != nil {
			return false, err.Error()
		}
		var state bgpSummary
		if err := json.Unmarshal(raw, &state); err != nil {
			return false, err.Error() + string(raw)
		}
		local, ok := state.Peers[c.nodeIP]
		cross, ok2 := state.Peers[remote.inner]
		return ok && ok2 && local.State == "Established" && cross.State == "Established" && local.PfxRcd > 0, string(raw)
	})
	l.save(c.side+"-bgp-summary.json", l.frr(c, "show bgp ipv4 unicast summary json"))
	peers := l.kube(c, "-n", "kube-system", "exec", c.cilium, "-c", "cilium-agent", "--", "cilium-dbg", "bgp", "peers")
	established := false
	for _, line := range strings.Split(string(peers), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 4 && fields[0] == fmt.Sprint(c.ciliumASN) && fields[1] == fmt.Sprint(c.asn) && fields[2] == c.loopback+":179" && fields[3] == "established" {
			established = true
		}
	}
	if !established {
		l.t.Fatalf("Cilium-side BGP session not established: %s", peers)
	}
	l.save(c.side+"-cilium-bgp-peers.txt", peers)
	advertised := l.kube(c, "-n", "kube-system", "exec", c.cilium, "-c", "cilium-agent", "--", "cilium-dbg", "bgp", "routes", "advertised", "ipv4", "unicast")
	exported := false
	for _, line := range strings.Split(string(advertised), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 4 && fields[0] == fmt.Sprint(c.ciliumASN) && fields[1] == c.loopback && fields[2] == c.prefix && fields[3] == c.nodeIP {
			exported = true
		}
	}
	if !exported {
		l.t.Fatalf("Cilium did not advertise actual node allocation with node next hop: %s", advertised)
	}
	l.save(c.side+"-cilium-advertised.txt", advertised)
}
func (l *lab) waitRoutes(c, remote *cluster) {
	// Assert actual Cilium allocation, never an aggregate or static network statement.
	l.poll("valid best local Cilium prefix "+c.side, time.Minute, func() (bool, string) {
		raw, err := l.try(10*time.Second, nil, "kubectl", l.kubeargs(c, "-n", namespace, "exec", "p2p-vpn-0", "-c", "frr", "--", "vtysh", "-c", "show bgp ipv4 unicast "+c.prefix+" json")...)
		if err != nil {
			return false, err.Error()
		}
		var state prefixState
		if err := json.Unmarshal(raw, &state); err != nil {
			return false, err.Error() + string(raw)
		}
		for _, path := range state.Paths {
			for _, hop := range path.NextHops {
				if state.Prefix == c.prefix && path.Valid && path.BestPath.Overall && path.ASPath.String == fmt.Sprint(c.ciliumASN) && path.Peer.PeerID == c.nodeIP && hop.IP == c.nodeIP && hop.Used {
					return true, string(raw)
				}
			}
		}
		return false, string(raw)
	})
	l.save(c.side+"-local-prefix.json", l.frr(c, "show bgp ipv4 unicast "+c.prefix+" json"))
	var advertised []byte
	l.poll("exact Cilium prefix exported "+c.side, time.Minute, func() (bool, string) {
		raw, err := l.try(10*time.Second, nil, "kubectl", l.kubeargs(c, "-n", namespace, "exec", "p2p-vpn-0", "-c", "frr", "--", "vtysh", "-c", "show bgp ipv4 unicast neighbors "+remote.inner+" advertised-routes json")...)
		if err != nil {
			return false, err.Error()
		}
		var state struct {
			Advertised map[string]any `json:"advertisedRoutes"`
		}
		if err := json.Unmarshal(raw, &state); err != nil {
			return false, err.Error() + string(raw)
		}
		_, ok := state.Advertised[c.prefix]
		advertised = raw
		return ok, string(raw)
	})
	l.save(c.side+"-exported-prefix.json", advertised)
	l.poll("remote node FIB via VXLAN "+c.side, time.Minute, func() (bool, string) {
		raw, err := l.try(10*time.Second, nil, "kubectl", l.kubeargs(c, "-n", namespace, "exec", "p2p-vpn-0", "-c", "p2p-vpn", "--", "ip", "-j", "route", "show", remote.prefix)...)
		if err != nil {
			return false, err.Error()
		}
		var routes []fibRoute
		if err := json.Unmarshal(raw, &routes); err != nil {
			return false, err.Error() + string(raw)
		}
		for _, r := range routes {
			if r.Dst != remote.prefix || r.Protocol != "bgp" {
				continue
			}
			if r.Gateway == remote.inner && r.Dev == "pv-vxlan42" {
				return true, string(raw)
			}
			for _, hop := range r.NextHops {
				if hop.Gateway == remote.inner && hop.Dev == "pv-vxlan42" {
					return true, string(raw)
				}
			}
		}
		return false, string(raw)
	})
	l.save(c.side+"-remote-fib.json", l.exec(c, "p2p-vpn", "ip", "-j", "route", "show", remote.prefix))
	remoteRaw := l.frr(c, "show bgp ipv4 unicast "+remote.prefix+" json")
	remoteState := decode[prefixState](l.t, remoteRaw)
	accepted := false
	for _, path := range remoteState.Paths {
		for _, hop := range path.NextHops {
			if remoteState.Prefix == remote.prefix && path.Valid && path.BestPath.Overall && path.ASPath.String == fmt.Sprintf("%d %d", remote.asn, remote.ciliumASN) && path.Peer.PeerID == remote.inner && hop.IP == remote.inner && hop.Used {
				accepted = true
			}
		}
	}
	if !accepted {
		l.t.Fatalf("remote Cilium prefix not valid/best with cross-FRR next hop: %s", remoteRaw)
	}
	l.save(c.side+"-remote-prefix.json", remoteRaw)
}
func (l *lab) bgpShutdown(c, remote *cluster, shutdown bool) {
	command := "neighbor " + remote.inner + " shutdown"
	if !shutdown {
		command = "no " + command
	}
	l.exec(c, "frr", "vtysh", "-c", "configure terminal", "-c", fmt.Sprintf("router bgp %d", c.asn), "-c", command)
}
func (l *lab) expectHTTPFailure(c, remote *cluster) {
	raw, err := l.try(12*time.Second, nil, "kubectl", l.kubeargs(c, "-n", namespace, "exec", "proof-"+c.side, "--", "python3", "/proof/probe.py", "http", remote.podIP, "--timeout", "4")...)
	if err == nil {
		l.t.Fatalf("HTTP unexpectedly worked after route withdrawal: %s", raw)
	}
	// kubectl or Python startup errors must not masquerade as network failure.
	if !containsAll(string(raw), `"probe": "http"`, `"success": false`) {
		l.t.Fatalf("withdrawal probe did not report a network failure: %v", err)
	}
	l.save(c.side+"-withdrawal-http.txt", raw)
}

type lockedBuffer struct {
	sync.Mutex
	b bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) { b.Lock(); defer b.Unlock(); return b.b.Write(p) }
func (b *lockedBuffer) String() string              { b.Lock(); defer b.Unlock(); return b.b.String() }

type capture struct {
	cmd    *exec.Cmd
	cancel context.CancelFunc
	done   chan error
	output *lockedBuffer
}

func (l *lab) startCapture(c *cluster, args []string, ready string) *capture {
	ctx, cancel := context.WithTimeout(l.ctx, 25*time.Second)
	cmd := l.command(ctx, "kubectl", l.kubeargs(c, args...)...)
	output := &lockedBuffer{}
	reader, writer := io.Pipe()
	cmd.Stdout = writer
	cmd.Stderr = writer
	if err := cmd.Start(); err != nil {
		cancel()
		l.t.Fatal(err)
	}
	captured := &capture{cmd: cmd, cancel: cancel, done: make(chan error, 1), output: output}
	readyCh := make(chan struct{})
	scanned := make(chan struct{})
	var once sync.Once
	go func() {
		defer close(scanned)
		scanner := bufio.NewScanner(reader)
		scanner.Buffer(make([]byte, 4096), 1024*1024)
		for scanner.Scan() {
			line := scanner.Text()
			output.Write([]byte(line + "\n"))
			if strings.Contains(line, ready) {
				once.Do(func() { close(readyCh) })
			}
		}
		reader.Close()
	}()
	go func() { err := cmd.Wait(); writer.Close(); <-scanned; captured.done <- err }()
	l.t.Cleanup(func() {
		cancel()
		if l.t.Failed() {
			select {
			case <-captured.done:
			case <-time.After(3 * time.Second):
			}
			text := l.redact(output.String())
			l.save(fmt.Sprintf("%s-capture-failure-%d.txt", c.side, time.Now().UnixNano()), []byte(text))
			l.t.Log(text)
		}
	})
	select {
	case <-readyCh:
		return captured
	case err := <-captured.done:
		cancel()
		l.t.Fatalf("capture failed before ready: %v\n%s", err, output.String())
	case <-ctx.Done():
		cancel()
		l.t.Fatalf("capture not ready: %s", output.String())
	}
	return nil
}
func (l *lab) finishCapture(capture *capture, name string, allowTimeout bool) string {
	l.t.Helper()
	err := <-capture.done
	capture.cancel()
	text := capture.output.String()
	l.save(name, []byte(text))
	if err != nil {
		var exit *exec.ExitError
		if !allowTimeout || !errors.As(err, &exit) || exit.ExitCode() != 124 {
			l.t.Fatalf("capture failed: %v\n%s", err, text)
		}
	}
	return text
}
func (l *lab) packetPath(c, remote *cluster) {
	// Both captures are armed before a single HTTP attempt; a failed proof is not retried.
	outer := l.startCapture(c, []string{"-n", namespace, "exec", "p2p-vpn-0", "-c", "p2p-vpn", "--", "sh", "-c", monitorCommand(15, "tcpdump -l -nn -vv -i tun0 -c 1 'udp port 4789 and udp[39] = 6 and udp[52:2] = 8080'")}, "listening on")
	inner := l.startCapture(c, []string{"-n", namespace, "exec", "p2p-vpn-0", "-c", "p2p-vpn", "--", "sh", "-c", monitorCommand(15, "tcpdump -l -nn -vv -i pv-vxlan42 -c 1 'host "+c.podIP+" and host "+remote.podIP+" and tcp port 8080'")}, "listening on")
	l.probe(c, remote, "http")
	innerText := l.finishCapture(inner, c.side+"-vxlan-inner.txt", false)
	outerText := l.finishCapture(outer, c.side+"-tun-outer.txt", false)
	if !containsAll(innerText, c.podIP, remote.podIP, "8080") {
		l.t.Fatalf("missing workload path on VXLAN: %s", innerText)
	}
	if !containsAll(outerText, c.vip, remote.vip, c.podIP, remote.podIP, "4789", "vni 42") {
		l.t.Fatalf("missing workload VXLAN42 packet on VPN tun0: %s", outerText)
	}
}
func (l *lab) policyDrop(c, remote *cluster) {
	monitor := l.startCapture(c, []string{"-n", "kube-system", "exec", c.cilium, "-c", "cilium-agent", "--", "sh", "-c", monitorCommand(10, "cilium-dbg monitor --type drop -v")}, "Listening for events")
	// Port 8081 is not allowed by the applied Cilium policy. Connecting to an
	// unserved port alone is insufficient: require an actual Policy denied event.
	code := "import socket,sys; s=socket.socket(); s.settimeout(3); s.connect(('" + remote.podIP + "',8081))"
	raw, err := l.try(8*time.Second, nil, "kubectl", l.kubeargs(c, "-n", namespace, "exec", "proof-"+c.side, "--", "python3", "-c", code)...)
	if err == nil {
		l.t.Fatalf("disallowed TCP unexpectedly connected: %s", raw)
	}
	text := l.finishCapture(monitor, c.side+"-policy-drops.txt", true)
	if !containsAll(text, "Policy denied", remote.podIP, "8081") {
		l.t.Fatalf("no observed Cilium policy drop for denied connection: %s", text)
	}
	l.probe(c, remote, "http")
}
