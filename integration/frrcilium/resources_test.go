//go:build integration

package frrcilium

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func resource(kind, name string, spec object) object {
	return object{"apiVersion": "cilium.io/v2", "kind": kind, "metadata": object{"name": name}, "spec": spec}
}
func (l *lab) installCilium(c *cluster, id int) {
	common, err := fixtures.ReadFile("testdata/cilium/values.common.json")
	if err != nil {
		l.t.Fatal(err)
	}
	values := decode[object](l.t, common)
	values["cluster"] = object{"name": c.name, "id": id}
	values["ipam"].(map[string]any)["operator"].(map[string]any)["clusterPoolIPv4PodCIDRList"] = []string{c.podCIDR}
	path := filepath.Join(l.root, c.side+"-cilium-values.json")
	if err := os.WriteFile(path, mustJSON(l.t, values), 0600); err != nil {
		l.t.Fatal(err)
	}
	l.run(5*time.Minute, nil, "helm", "upgrade", "--install", "cilium", "cilium", "--repo", "https://helm.cilium.io/", "--version", "1.18.3", "--namespace", "kube-system", "--kubeconfig", c.kubeconfig, "-f", path, "--wait", "--timeout", "4m")
	l.kube(c, "-n", "kube-system", "rollout", "status", "daemonset/cilium", "--timeout=180s")
	pods := decode[struct {
		Items []struct{ Metadata struct{ Name string } }
	}](l.t, l.kube(c, "-n", "kube-system", "get", "pods", "-l", "k8s-app=cilium", "-o", "json"))
	if len(pods.Items) != 1 {
		l.t.Fatalf("expected one Cilium node, got %d", len(pods.Items))
	}
	c.cilium = pods.Items[0].Metadata.Name
	status := l.kube(c, "-n", "kube-system", "exec", c.cilium, "-c", "cilium-agent", "--", "cilium-dbg", "status", "--all-health", "--verbose")
	l.save(c.side+"-cilium-status.txt", status)
	brief := l.kube(c, "-n", "kube-system", "exec", c.cilium, "-c", "cilium-agent", "--", "cilium-dbg", "status", "--brief")
	if strings.TrimSpace(string(brief)) != "OK" {
		l.t.Fatalf("Cilium status not OK: %s", brief)
	}
	node := decode[struct {
		Spec struct {
			IPAM struct {
				PodCIDRs []string `json:"podCIDRs"`
			}
		}
	}](l.t, l.kube(c, "get", "ciliumnode", c.node, "-o", "json"))
	if len(node.Spec.IPAM.PodCIDRs) != 1 {
		l.t.Fatalf("expected one actual Cilium IPv4 node CIDR: %+v", node.Spec.IPAM.PodCIDRs)
	}
	p, err := netip.ParsePrefix(node.Spec.IPAM.PodCIDRs[0])
	if err != nil || !p.Addr().Is4() || p.Bits() != 24 {
		l.t.Fatalf("actual node allocation must be IPv4 /24, got %v", node.Spec.IPAM.PodCIDRs)
	}
	c.prefix = p.String()
}
func (l *lab) installGateway(c *cluster, relay string) {
	remote := l.clusters[0]
	if remote == c {
		remote = l.clusters[1]
	}
	values := object{
		"replicaCount": 1, "hostNetwork": true,
		"image":       object{"repository": "pv-frr-vpn", "tag": l.id, "pullPolicy": "IfNotPresent", "command": []string{"/usr/local/bin/p2p-vpn"}},
		"frr":         object{"image": object{"repository": "quay.io/frrouting/frr", "tag": "9.1.0", "pullPolicy": "IfNotPresent"}, "waitForNetworkFile": "/run/p2p-proof/network-ready", "networkWaitSeconds": 90},
		"p2pVpn":      object{"address": c.vip + "/24", "p2pPort": 4001, "cluster": l.network, "bootstrapPeers": []string{relay}, "advertise": []string{}, "dataKeySecretName": "p2p-vpn", "dataKeySecretKey": "token", "generateDataKey": false, "identitySecretName": "", "configMapName": "", "isBootstrapPeer": false, "webUITlsSecretName": ""},
		"bgp":         object{"localAS": c.asn, "ciliumPeerAS": c.ciliumASN, "routerId": c.vip, "ciliumPeers": []string{c.nodeIP}, "listenAddresses": []string{c.loopback, c.inner}, "allowMartianNextHop": true, "vpnPeers": []string{remote.inner}, "localCIDRs": []string{}},
		"persistence": object{"enabled": false}, "networkPolicy": object{"enabled": false}, "metrics": object{"enabled": false, "serviceMonitor": object{"enabled": false}, "prometheusRule": object{"enabled": false}},
		"nodeSelector": object{"kubernetes.io/hostname": c.node}, "tolerations": []object{{"operator": "Exists", "effect": "NoSchedule"}},
	}
	chart := filepath.Join(l.root, "testdata/chart")
	if l.externalChart != "" {
		chart = l.externalChart
		values["network"] = object{"startupTimeoutSeconds": 90}
		values["vxlan"] = object{"enabled": true, "interface": "pv-vxlan42", "id": 42, "port": 4789, "mtu": 1350, "address": c.inner + "/30", "remoteVirtualIPs": []string{remote.vip}}
		values["bgp"].(object)["localAddresses"] = []string{c.loopback + "/32"}
		delete(values["image"].(object), "command")
		delete(values["frr"].(object), "waitForNetworkFile")
		delete(values["frr"].(object), "networkWaitSeconds")
		// Prerequisites belong to the lab-owned node, not the production chart.
		l.run(20*time.Second, nil, "docker", "exec", "--privileged", c.node, "sysctl", "-w", "net.ipv4.ip_forward=1", "net.ipv4.conf.all.rp_filter=0", "net.ipv4.conf.default.rp_filter=0")
	}
	path := filepath.Join(l.root, c.side+"-gateway-values.json")
	if err := os.WriteFile(path, mustJSON(l.t, values), 0600); err != nil {
		l.t.Fatal(err)
	}
	// The embedded fixture waits for the lab's network setup; a candidate chart
	// must create its own loopback/VXLAN before its local-only readiness succeeds.
	l.run(time.Minute, nil, "helm", "upgrade", "--install", "p2p-vpn", chart, "--namespace", namespace, "--kubeconfig", c.kubeconfig, "-f", path)
	l.kube(c, "-n", namespace, "wait", "--for=jsonpath={.status.phase}=Running", "pod/p2p-vpn-0", "--timeout=90s")
	if l.externalChart == "" {
		script := fmt.Sprintf(`set -eu
remaining=60
until ip -4 address show dev tun0 2>/dev/null | grep -F 'inet %s/' >/dev/null; do
 [ "$remaining" -gt 0 ] || { echo 'VPN VIP not ready' >&2; exit 1; }
 remaining=$((remaining-1)); sleep 1
done
ip address add %s/32 dev lo
ip link add pv-vxlan42 type vxlan id 42 dev tun0 local %s remote %s dstport 4789 nolearning
ip link set pv-vxlan42 alias p2pvpn-%s
ip address add %s/30 dev pv-vxlan42
ip link set pv-vxlan42 mtu 1350 up
sysctl -w net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0 net.ipv4.conf.tun0.rp_filter=0 net.ipv4.conf.pv-vxlan42.rp_filter=0
touch /run/p2p-proof/network-ready
`, c.vip, c.loopback, c.vip, remote.vip, l.id, c.inner)
		l.run(80*time.Second, []byte(script), "kubectl", l.kubeargs(c, "-n", namespace, "exec", "-i", "p2p-vpn-0", "-c", "p2p-vpn", "--", "/bin/sh", "-se")...)
	}
	l.kube(c, "-n", namespace, "rollout", "status", "statefulset/p2p-vpn", "--timeout=90s")
	labels := object{"p2p-proof/advertise": "node-podcidr"}
	ad := resource("CiliumBGPAdvertisement", "proof-node-podcidr", object{"advertisements": []object{{"advertisementType": "PodCIDR"}}})
	ad["metadata"].(map[string]any)["labels"] = labels
	peer := resource("CiliumBGPPeerConfig", "proof-local-frr", object{"transport": object{"peerPort": 179}, "timers": object{"connectRetryTimeSeconds": 3, "holdTimeSeconds": 9, "keepAliveTimeSeconds": 3}, "gracefulRestart": object{"enabled": false}, "ebgpMultihop": 2, "families": []object{{"afi": "ipv4", "safi": "unicast", "advertisements": object{"matchLabels": labels}}}})
	config := resource("CiliumBGPClusterConfig", "proof-local-frr", object{"nodeSelector": object{"matchLabels": object{"kubernetes.io/hostname": c.node}}, "bgpInstances": []object{{"name": "cilium-to-local-frr", "localASN": c.ciliumASN, "peers": []object{{"name": "local-frr", "peerASN": c.asn, "peerAddress": c.loopback, "peerConfigRef": object{"name": "proof-local-frr"}}}}}})
	override := resource("CiliumBGPNodeConfigOverride", c.node, object{"bgpInstances": []object{{"name": "cilium-to-local-frr", "routerID": c.nodeIP, "peers": []object{{"name": "local-frr", "localAddress": c.nodeIP}}}}})
	l.apply(c, object{"apiVersion": "v1", "kind": "List", "items": []object{ad, peer, config, override}})
}
func (l *lab) workloads(c *cluster) {
	remote := l.clusters[0]
	if remote == c {
		remote = l.clusters[1]
	}
	scripts := object{}
	for _, name := range []string{"server.py", "probe.py"} {
		b, err := fixtures.ReadFile("testdata/workloads/" + name)
		if err != nil {
			l.t.Fatal(err)
		}
		scripts[name] = string(b)
	}
	ports := []object{{"port": "8080", "protocol": "TCP"}, {"port": "9090", "protocol": "UDP"}}
	policy := resource("CiliumNetworkPolicy", "proof-cross-cluster-only", object{"endpointSelector": object{"matchLabels": object{"app": "p2p-proof"}}, "ingress": []object{{"fromCIDR": []string{remote.podCIDR}, "toPorts": []object{{"ports": ports}}}}, "egress": []object{{"toCIDR": []string{remote.podCIDR}, "toPorts": []object{{"ports": ports}}}}})
	policy["metadata"].(map[string]any)["namespace"] = namespace
	pod := object{"apiVersion": "v1", "kind": "Pod", "metadata": object{"name": "proof-" + c.side, "namespace": namespace, "labels": object{"app": "p2p-proof", "proof-cluster": c.side}}, "spec": object{"hostNetwork": false, "automountServiceAccountToken": false, "nodeSelector": object{"kubernetes.io/hostname": c.node}, "tolerations": []object{{"key": "node-role.kubernetes.io/control-plane", "operator": "Exists", "effect": "NoSchedule"}}, "containers": []object{{"name": "echo", "image": l.image, "imagePullPolicy": "IfNotPresent", "command": []string{"python3", "-u", "/proof/server.py"}, "env": []object{{"name": "CLUSTER_NAME", "value": c.name}, {"name": "PYTHONDONTWRITEBYTECODE", "value": "1"}}, "securityContext": object{"runAsUser": 0, "allowPrivilegeEscalation": false, "capabilities": object{"drop": []string{"ALL"}, "add": []string{"NET_RAW"}}, "readOnlyRootFilesystem": true}, "resources": object{"requests": object{"cpu": "20m", "memory": "24Mi"}, "limits": object{"memory": "96Mi"}}, "readinessProbe": object{"exec": object{"command": []string{"python3", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/ready',timeout=1).read()"}}, "periodSeconds": 3}, "volumeMounts": []object{{"name": "scripts", "mountPath": "/proof", "readOnly": true}}}}, "volumes": []object{{"name": "scripts", "configMap": object{"name": "proof-scripts", "defaultMode": 292}}}}}
	l.apply(c, object{"apiVersion": "v1", "kind": "List", "items": []object{{"apiVersion": "v1", "kind": "ConfigMap", "metadata": object{"name": "proof-scripts", "namespace": namespace}, "data": scripts}, policy, pod}})
	l.kube(c, "-n", namespace, "wait", "--for=condition=Ready", "pod/proof-"+c.side, "--timeout=120s")
	p := decode[struct {
		Status struct {
			PodIP string `json:"podIP"`
		}
	}](l.t, l.kube(c, "-n", namespace, "get", "pod", "proof-"+c.side, "-o", "json"))
	c.podIP = p.Status.PodIP
	prefix, _ := netip.ParsePrefix(c.prefix)
	ip, err := netip.ParseAddr(c.podIP)
	if err != nil || !prefix.Contains(ip) {
		l.t.Fatalf("workload IP %q outside actual node CIDR %s", c.podIP, c.prefix)
	}
	l.save(c.side+"-allocation.json", mustJSON(l.t, object{"cluster": c.name, "node": c.node, "node_ip": c.nodeIP, "node_cidr": c.prefix, "pod_ip": c.podIP, "cilium_pod": c.cilium}))
}

func (l *lab) probe(c, remote *cluster, mode string) []byte {
	b := l.kube(c, "-n", namespace, "exec", "proof-"+c.side, "--", "python3", "/proof/probe.py", mode, remote.podIP, "--expected-source", c.podIP, "--expected-cluster", remote.name, "--timeout", "5", "--size", "1272")
	report := decode[struct {
		Success bool `json:"success"`
	}](l.t, b)
	if !report.Success {
		l.t.Fatalf("unsuccessful %s proof: %s", mode, b)
	}
	l.save(c.side+"-"+mode+".json", b)
	return b
}
func (l *lab) ping(c, remote *cluster) {
	l.exec(c, "p2p-vpn", "ping", "-c", "3", "-W", "2", remote.vip)
}
func (l *lab) assertNoAdvertisements(c *cluster) {
	raw := l.exec(c, "p2p-vpn", "curl", "--fail", "--silent", "--max-time", "5", "http://127.0.0.1:4040/api/status")
	state := decode[struct {
		Connected bool `json:"connected"`
		Peers     []struct {
			Advertised []string `json:"advertised_subnets"`
			Accepted   []string `json:"accepted_subnets"`
		} `json:"endpoints"`
	}](l.t, raw)
	if !state.Connected || len(state.Peers) == 0 {
		l.t.Fatalf("VPN not connected with peer: %s", raw)
	}
	for _, peer := range state.Peers {
		if len(peer.Advertised) != 0 || len(peer.Accepted) != 0 {
			l.t.Fatalf("Go VPN must not bypass BGP with subnet advertisements: %s", raw)
		}
	}
	l.save(c.side+"-vpn-status.json", raw)
}

// monitorCommand terminates itself even if kubectl loses its connection.
func monitorCommand(seconds int, command string) string {
	return fmt.Sprintf("timeout %d %s", seconds, command)
}
func containsAll(s string, words ...string) bool {
	for _, word := range words {
		if !strings.Contains(s, word) {
			return false
		}
	}
	return true
}
