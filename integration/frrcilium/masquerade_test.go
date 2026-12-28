//go:build integration

package frrcilium

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"
)

const masqueradeClientVIP = "10.203.255.2"

// TestGatewayMasquerade uses real kernel TUNs and the ordinary Go CLI. Docker
// owns all namespaces; neither kind/Cilium nor host forwarding changes are used.
func TestGatewayMasquerade(t *testing.T) {
	l := newLab(t)
	l.clusters = nil
	m := &masqueradeLab{lab: l, gateway: "pv-nat-gateway-" + l.id, client: "pv-nat-client-" + l.id, backend: "pv-nat-backend-" + l.id, direct: "pv-nat-direct-" + l.id, lan: l.network + "-lan", sentinel: "pv_sentinel_" + l.id}
	l.containers = []string{m.gateway, m.client, m.backend, m.direct}
	l.networks = []string{m.lan}
	t.Cleanup(func() {
		l.t = t
		if !t.Failed() && l.artifacts == "" {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		for _, container := range l.containers {
			out, err := l.tryContext(ctx, 4*time.Second, nil, "docker", "exec", container, "sh", "-c", "cat /tmp/vpn.log /tmp/backend.log /tmp/off-syn.txt 2>/dev/null; ip -j address; ip -j route; nft -j list ruleset")
			if err != nil {
				out = append(out, []byte(err.Error())...)
			}
			l.save(container+"-diagnostics.txt", out)
			if t.Failed() {
				t.Logf("%s diagnostics:\n%s", container, l.redact(string(out)))
			}
		}
	})
	l.dockerPrerequisites()
	l.buildVPNImage()
	m.setup()

	// OFF is deliberately an omitted flag, not an explicit false override.
	m.start(false, "off")
	m.assertRules("off", false)
	m.observeUntranslatedFailure()
	m.stop("off")

	var previousTable string
	for _, generation := range []string{"on", "reconnect"} {
		m.start(true, generation)
		table := m.assertRules(generation, true)
		if table == previousTable {
			t.Fatalf("reconnect reused an owned nftables table: %s", table)
		}
		previousTable = table
		m.probe(m.client, "http", m.gatewayLAN, generation+"-http")
		m.probe(m.client, "udp", m.gatewayLAN, generation+"-udp")
		// This packet traverses the same gateway and destination LAN, but
		// enters its physical transport interface, not its TUN.
		m.probe(m.direct, "http", m.directIP, generation+"-non-tun-http")
		m.probe(m.direct, "udp", m.directIP, generation+"-non-tun-udp")
		m.stop(generation)
	}
	m.crashDoesNotReactivateNAT()
	m.failedHostStartup()
}

type masqueradeLab struct {
	*lab
	gateway, client, backend, direct, lan, sentinel string
	gatewayIP, gatewayLAN, backendIP, directIP      string
	transportCIDR, backendCIDR, transportGateway    string
	gatewayPeer                                     string
	sentinelState                                   object
}

func (m *masqueradeLab) exec(container string, args ...string) []byte {
	m.t.Helper()
	return m.run(20*time.Second, nil, "docker", append([]string{"exec", container}, args...)...)
}

func (m *masqueradeLab) tryExec(timeout time.Duration, container string, args ...string) ([]byte, error) {
	return m.try(timeout, nil, "docker", append([]string{"exec", container}, args...)...)
}

func (m *masqueradeLab) setup() {
	for _, network := range []string{m.network, m.lan} {
		// Disable bridge SNAT without --internal: Docker's internal-network
		// filtering rejects source-preserving routed traffic before the LAN.
		// No daemon firewall rules or host sysctls are edited by the test.
		m.run(time.Minute, nil, "docker", "network", "create", "--opt", "com.docker.network.bridge.enable_ip_masquerade=false", "--label", "p2pvpn.test.run="+m.id, network)
		config := decode[[]struct {
			IPAM struct {
				Config []struct{ Subnet, Gateway string }
			}
		}](m.t, m.run(20*time.Second, nil, "docker", "network", "inspect", network))
		if len(config) != 1 || len(config[0].IPAM.Config) != 1 {
			m.t.Fatalf("expected a single Docker IPv4 allocation: %+v", config)
		}
		allocation := config[0].IPAM.Config[0]
		prefix, err := netip.ParsePrefix(allocation.Subnet)
		if err != nil || !prefix.Addr().Is4() || prefix.Contains(netip.MustParseAddr(masqueradeClientVIP)) {
			m.t.Fatalf("Docker allocation overlaps test mesh or is not IPv4: %+v", allocation)
		}
		if network == m.network {
			m.transportCIDR, m.transportGateway = prefix.String(), allocation.Gateway
		} else {
			m.backendCIDR = prefix.String()
		}
	}
	m.run(time.Minute, nil, "docker", "volume", "create", "--label", "p2pvpn.test.run="+m.id, m.volume)
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		m.t.Fatal(err)
	}
	token := hex.EncodeToString(key)
	m.secrets = append(m.secrets, token)
	m.run(time.Minute, []byte(token), "docker", "run", "--rm", "--name", m.relay+"-init", "--label", "p2pvpn.test.run="+m.id, "-i", "-v", m.volume+":/state", "--entrypoint", "sh", m.image, "-ec", "umask 077; mkdir -p /state/gateway /state/client; chmod 700 /state /state/gateway /state/client; cat > /state/data.key")
	for _, container := range m.containers {
		network := m.network
		if container == m.backend {
			network = m.lan
		}
		args := []string{"run", "-d", "--name", container, "--label", "p2pvpn.test.run=" + m.id, "--network", network, "--cap-drop", "ALL", "--cap-add", "NET_ADMIN", "--cap-add", "NET_RAW"}
		if container == m.gateway || container == m.client {
			args = append(args, "--device", "/dev/net/tun", "-v", m.volume+":/state")
		}
		if container == m.gateway {
			args = append(args, "--sysctl", "net.ipv4.ip_forward=1")
		} else {
			args = append(args, "--sysctl", "net.ipv4.ip_forward=0")
		}
		if container == m.backend {
			args = append(args, "--cap-add", "SETUID", "--cap-add", "SETGID")
		}
		args = append(args, "--sysctl", "net.ipv4.conf.all.rp_filter=0", "--sysctl", "net.ipv4.conf.default.rp_filter=0")
		args = append(args, "--entrypoint", "sh", m.image, "-ec", "exec sleep infinity")
		m.run(time.Minute, nil, "docker", args...)
	}
	m.run(20*time.Second, nil, "docker", "network", "connect", m.lan, m.gateway)
	m.gatewayIP = m.address(m.gateway, m.network)
	m.gatewayLAN = m.address(m.gateway, m.lan)
	m.backendIP = m.address(m.backend, m.lan)
	m.directIP = m.address(m.direct, m.network)
	if forwarding := strings.TrimSpace(string(m.exec(m.gateway, "cat", "/proc/sys/net/ipv4/ip_forward"))); forwarding != "1" {
		m.t.Fatalf("owned gateway namespace did not enable forwarding: %q", forwarding)
	}
	for _, container := range []string{m.gateway, m.client, m.direct} {
		m.exec(container, "ip", "route", "replace", "default", "via", m.transportGateway, "dev", "eth0")
	}
	// The backend can answer direct transport-LAN probes, but has neither a
	// default route nor any route to the VPN mesh. No missing-return-route
	// claim below is inferred from an HTTP timeout alone.
	m.exec(m.backend, "ip", "route", "flush", "default")
	m.exec(m.backend, "ip", "route", "add", m.transportCIDR, "via", m.gatewayLAN)
	m.exec(m.direct, "ip", "route", "add", m.backendCIDR, "via", m.gatewayIP)
	for _, container := range m.containers {
		rules := m.nft(container)
		for _, item := range rules.NFTables {
			// Docker may install its embedded resolver's loopback-only
			// DNAT/SNAT rules. They cannot match any non-loopback proof
			// packet; no other pre-existing rules are allowed.
			if raw, ok := item["rule"]; ok && !bytes.Contains(raw, []byte("127.0.0.11")) {
				m.t.Fatalf("fresh namespace %s has non-DNS netfilter rules: %s", container, raw)
			}
		}
		legacy := m.exec(container, "iptables-save", "-t", "nat")
		m.save(container+"-initial-iptables-nat.txt", legacy)
		for _, line := range strings.Split(string(legacy), "\n") {
			if strings.HasPrefix(line, "-A ") && !strings.Contains(line, "127.0.0.11") {
				m.t.Fatalf("fresh namespace %s has non-DNS iptables NAT: %s", container, line)
			}
		}
	}
	if out, err := m.tryExec(5*time.Second, m.backend, "ip", "-j", "route", "get", masqueradeClientVIP); err == nil {
		m.t.Fatalf("backend unexpectedly has a return route to mesh: %s", out)
	} else {
		if !strings.Contains(strings.ToLower(string(out)+err.Error()), "unreachable") {
			m.t.Fatalf("backend route inspection failed unexpectedly: %v", err)
		}
		m.save("backend-no-mesh-route.txt", append(out, []byte(err.Error())...))
	}
	m.exec(m.gateway, "nft", "add", "table", "ip", m.sentinel)
	m.exec(m.gateway, "nft", "add", "chain", "ip", m.sentinel, "keep")
	m.exec(m.gateway, "nft", "add", "rule", "ip", m.sentinel, "keep", "counter")
	m.sentinelState = decode[object](m.t, m.exec(m.gateway, "nft", "-j", "list", "table", "ip", m.sentinel))
	server, err := fixtures.ReadFile("testdata/workloads/server.py")
	if err != nil {
		m.t.Fatal(err)
	}
	m.run(20*time.Second, server, "docker", "exec", "-i", m.backend, "sh", "-ec", "umask 077; cat > /tmp/server.py")
	m.run(20*time.Second, nil, "docker", "exec", "-d", "-e", "CLUSTER_NAME="+m.id, m.backend, "sh", "-ec", "exec python3 -u /tmp/server.py > /tmp/backend.log 2>&1")
	m.poll("backend HTTP server", 15*time.Second, func() (bool, string) {
		out, err := m.tryExec(5*time.Second, m.backend, "curl", "--fail", "--silent", "--max-time", "2", "http://127.0.0.1:8080/ready")
		return err == nil, string(out)
	})
	m.gatewayPeer = strings.TrimSpace(string(m.stdout(20*time.Second, "docker", "exec", m.gateway, "/usr/local/bin/p2p-vpn", "-mode=endpoint", "-identity=/state/gateway/identity.key", "-data-dir=/state/gateway", "-print-peer-id")))
	if strings.ContainsAny(m.gatewayPeer, " \n\t") || !strings.HasPrefix(m.gatewayPeer, "Qm") && !strings.HasPrefix(m.gatewayPeer, "12D3") {
		m.t.Fatalf("invalid gateway peer identity: %q", m.gatewayPeer)
	}
	m.save("nat-resources.json", mustJSON(m.t, object{"gateway": m.gateway, "client": m.client, "backend": m.backend, "direct": m.direct, "transport_cidr": m.transportCIDR, "backend_cidr": m.backendCIDR, "gateway_transport_ip": m.gatewayIP, "gateway_lan_ip": m.gatewayLAN, "backend_ip": m.backendIP, "direct_ip": m.directIP, "client_vip": masqueradeClientVIP}))
}

func (m *masqueradeLab) address(container, network string) string {
	address := strings.TrimSpace(string(m.run(20*time.Second, nil, "docker", "inspect", container, "--format", "{{(index .NetworkSettings.Networks \""+network+"\").IPAddress}}")))
	if ip, err := netip.ParseAddr(address); err != nil || !ip.Is4() {
		m.t.Fatalf("invalid Docker IPv4 address for %s: %q", container, address)
	}
	return address
}

func (m *masqueradeLab) vpnArgs(container string, enabled bool) []string {
	side, vip := "gateway", "10.203.255.1"
	if container == m.client {
		side, vip = "client", masqueradeClientVIP
	}
	args := []string{"/usr/local/bin/p2p-vpn", "-mode=endpoint", "-port=4001", "-cluster=" + m.network, "-identity=/state/" + side + "/identity.key", "-data-dir=/state/" + side, "-datakey=/state/data.key", "-tun-ip=" + vip + "/24", "-gui-host=127.0.0.1", "-no-browser"}
	if container == m.gateway {
		args = append(args, "-advertise="+m.backendCIDR)
		if enabled {
			args = append(args, "-masquerade")
		}
	} else {
		args = append(args, "-relays=/ip4/"+m.gatewayIP+"/tcp/4001/p2p/"+m.gatewayPeer)
	}
	return args
}

func (m *masqueradeLab) start(enabled bool, generation string) {
	for _, container := range []string{m.gateway, m.client} {
		// The namespace keeper survives the CLI process so cleanup can be
		// inspected after normal Node.Stop, not hidden by namespace teardown.
		m.run(20*time.Second, nil, "docker", append([]string{"exec", "-d", container, "sh", "-ec", "umask 077; echo $$ > /tmp/vpn.pid; exec \"$@\" > /tmp/vpn.log 2>&1", "vpn"}, m.vpnArgs(container, enabled)...)...)
		m.poll(container+" native VPN startup", 45*time.Second, func() (bool, string) {
			out, err := m.tryExec(5*time.Second, container, "curl", "--fail", "--silent", "--max-time", "2", "http://127.0.0.1:4040/api/status")
			if err != nil {
				return false, err.Error()
			}
			var status struct {
				Connected bool `json:"connected"`
			}
			return json.Unmarshal(out, &status) == nil && status.Connected, string(out)
		})
		m.exec(container, "ip", "tuntap", "show", "dev", "tun0")
	}
	m.poll("advertised backend route through native TUN", 45*time.Second, func() (bool, string) {
		out, err := m.tryExec(5*time.Second, m.client, "ip", "-j", "route", "get", m.backendIP)
		if err != nil {
			return false, err.Error()
		}
		var routes []struct{ Dev, Prefsrc string }
		return json.Unmarshal(out, &routes) == nil && len(routes) == 1 && routes[0].Dev == "tun0" && routes[0].Prefsrc == masqueradeClientVIP, string(out)
	})
	for _, container := range []string{m.gateway, m.client} {
		m.save(generation+"-"+container+"-status.json", m.exec(container, "curl", "--fail", "--silent", "--max-time", "3", "http://127.0.0.1:4040/api/status"))
	}
}

func (m *masqueradeLab) stop(generation string) {
	m.stopProcesses(generation, "TERM")
	m.assertRules(generation+"-stopped", false)
}

func (m *masqueradeLab) stopProcesses(generation, signal string) {
	for _, container := range []string{m.client, m.gateway} {
		m.exec(container, "sh", "-ec", "kill -"+signal+" \"$(cat /tmp/vpn.pid)\"")
		m.poll(container+" process exit", 25*time.Second, func() (bool, string) {
			out, err := m.tryExec(5*time.Second, container, "sh", "-ec", "! kill -0 \"$(cat /tmp/vpn.pid)\" 2>/dev/null")
			return err == nil, string(out)
		})
		m.save(generation+"-"+container+"-vpn.log", m.exec(container, "cat", "/tmp/vpn.log"))
		if out, err := m.tryExec(5*time.Second, container, "ip", "link", "show", "tun0"); err == nil {
			m.t.Fatalf("native TUN survived process exit: %s", out)
		}
	}
}

func (m *masqueradeLab) crashDoesNotReactivateNAT() {
	m.start(true, "before-crash")
	staleTable := m.assertRules("before-crash", true)
	m.stopProcesses("crash", "KILL")
	// A crash cannot run Node.Stop. Its stale rules must not masquerade a
	// different TUN instance merely because the kernel reused the name tun0.
	m.start(false, "after-crash")
	m.observeUntranslatedFailure()
	// This table was deliberately orphaned by the test in its owned namespace.
	m.exec(m.gateway, "nft", "delete", "table", "ip", staleTable)
	m.stop("after-crash")
}

type nftDocument struct {
	NFTables []map[string]json.RawMessage `json:"nftables"`
}

func (m *masqueradeLab) nft(container string) nftDocument {
	return decode[nftDocument](m.t, m.exec(container, "nft", "-j", "list", "ruleset"))
}

func (m *masqueradeLab) assertRules(label string, enabled bool) string {
	document := m.nft(m.gateway)
	m.save(label+"-nft.json", mustJSON(m.t, document))
	state := decode[object](m.t, m.exec(m.gateway, "nft", "-j", "list", "table", "ip", m.sentinel))
	if !reflect.DeepEqual(state, m.sentinelState) {
		m.t.Fatalf("foreign sentinel table changed: before=%s after=%s", mustJSON(m.t, m.sentinelState), mustJSON(m.t, state))
	}
	var table string
	chains, rules := 0, 0
	for _, item := range document.NFTables {
		for kind, raw := range item {
			var value struct {
				Family, Name, Table, Chain, Type, Hook string
			}
			if err := json.Unmarshal(raw, &value); err != nil {
				m.t.Fatal(err)
			}
			if kind == "table" && strings.HasPrefix(value.Name, "p2pvpn_") {
				if table != "" || value.Family != "ip" {
					m.t.Fatalf("unexpected owned NAT tables: %s", mustJSON(m.t, document))
				}
				table = value.Name
			}
			if !strings.HasPrefix(value.Table, "p2pvpn_") {
				if kind == "rule" && value.Table != m.sentinel && !bytes.Contains(raw, []byte("127.0.0.11")) {
					m.t.Fatalf("unexpected non-owned rule in gateway namespace: %s", raw)
				}
				continue
			}
			switch kind {
			case "chain":
				chains++
				if value.Name != "postrouting" || value.Type != "nat" || value.Hook != "postrouting" {
					m.t.Fatalf("unexpected NAT chain: %s", raw)
				}
			case "rule":
				rules++
				if value.Chain != "postrouting" || !bytes.Contains(raw, []byte("masquerade")) {
					m.t.Fatalf("unexpected masquerade action: %s", raw)
				}
			}
		}
	}
	if enabled && (table == "" || chains != 1 || rules != 1) || !enabled && (table != "" || chains != 0 || rules != 0) {
		m.t.Fatalf("masquerade enabled=%t, table=%q chains=%d rules=%d: %s", enabled, table, chains, rules, mustJSON(m.t, document))
	}
	return table
}

func (m *masqueradeLab) observeUntranslatedFailure() {
	filter := "tcp dst port 8080 and src host " + masqueradeClientVIP + " and tcp[tcpflags] & tcp-syn != 0"
	m.run(20*time.Second, nil, "docker", "exec", "-d", m.backend, "sh", "-ec", "exec timeout 15 tcpdump -Z root -n -l -i eth0 -c 1 \"$1\" > /tmp/off-syn.txt 2>/tmp/off-capture.log", "capture", filter)
	m.poll("backend SYN capture readiness", 5*time.Second, func() (bool, string) {
		out, err := m.tryExec(3*time.Second, m.backend, "cat", "/tmp/off-capture.log")
		return err == nil && bytes.Contains(out, []byte("listening on")), string(out)
	})
	out, err := m.tryExec(8*time.Second, m.client, "python3", "-c", masqueradeProbe, "http", m.backendIP, masqueradeClientVIP, "off", m.id)
	m.save("off-http-failure.txt", out)
	if err == nil || !bytes.Contains(out, []byte(`"success": false`)) {
		m.t.Fatalf("default NAT-off HTTP unexpectedly succeeded or did not run: err=%v output=%s", err, out)
	}
	m.poll("backend observation of original client SYN", 5*time.Second, func() (bool, string) {
		out, err := m.tryExec(3*time.Second, m.backend, "cat", "/tmp/off-syn.txt")
		if err == nil && containsAll(string(out), masqueradeClientVIP+".", m.backendIP+".8080", "Flags [S]") {
			m.save("off-backend-syn.txt", out)
			return true, string(out)
		}
		return false, string(out)
	})
}

func (m *masqueradeLab) probe(container, protocol, expectedSource, label string) {
	out := m.exec(container, "python3", "-c", masqueradeProbe, protocol, m.backendIP, expectedSource, label, m.id)
	var report struct {
		Success bool `json:"success"`
	}
	if err := json.Unmarshal(out, &report); err != nil || !report.Success {
		m.t.Fatalf("%s probe did not report success: %s (%v)", label, out, err)
	}
	m.save(label+".json", out)
}

func (m *masqueradeLab) failedHostStartup() {
	// An out-of-range listener port fails libp2p's address construction.
	// TUN configuration and NAT activation precede MakeHost; unlike a busy
	// TCP port, this cannot succeed through a fallback QUIC/loopback listener.
	args := append([]string{"exec", m.gateway}, m.vpnArgs(m.gateway, true)...)
	args = append(args, "-port=65536", "-disable-gui")
	out, err := m.try(30*time.Second, nil, "docker", args...)
	m.save("failed-host-startup.txt", out)
	if err == nil || !bytes.Contains(out, []byte("failed to initialize libp2p host")) {
		m.t.Fatalf("expected native startup to reach host address failure: err=%v output=%s", err, out)
	}
	m.assertRules("failed-host-startup-rolled-back", false)
	if out, err := m.tryExec(5*time.Second, m.gateway, "ip", "link", "show", "tun0"); err == nil {
		m.t.Fatalf("startup rollback left native TUN active: %s", out)
	}
}

// The server's reports are observations inside the backend namespace, not
// client-side getsockname guesses; UDP additionally proves byte-exact replies.
const masqueradeProbe = `import http.client,json,socket,sys
protocol,peer,expected,label,cluster=sys.argv[1:]
try:
    payload=(label.encode()+b"-payload-")*40
    if protocol=="udp":
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
            sock.settimeout(3)
            sock.sendto(payload,(peer,9090))
            echoed,remote=sock.recvfrom(65535)
            if echoed!=payload or remote[0]!=peer:
                raise RuntimeError("UDP reply mismatch")
    connection=http.client.HTTPConnection(peer,8080,timeout=3)
    try:
        connection.request("GET","/"+label)
        response=connection.getresponse()
        report=json.loads(response.read())
        if response.status!=200 or report["cluster"]!=cluster:
            raise RuntimeError("unexpected backend response")
        if report["source_ip"]!=expected:
            raise RuntimeError("backend HTTP source mismatch: "+json.dumps(report))
        if protocol=="udp":
            observed=report["stats"]["udp_last_peer"]
            if not observed or observed["source_ip"]!=expected or observed["bytes"]!=len(payload):
                raise RuntimeError("backend UDP source mismatch: "+json.dumps(report))
        print(json.dumps({"success":True,"protocol":protocol,"backend_observed":report},sort_keys=True))
    finally:
        connection.close()
except Exception as error:
    print(json.dumps({"success":False,"error":str(error)}),flush=True)
    sys.exit(1)
`
