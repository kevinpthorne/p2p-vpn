//go:build integration

package frrcilium

import (
	"bytes"
	"context"
	"crypto/rand"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

//go:embed all:testdata
var fixtures embed.FS

const (
	nodeImage = "kindest/node:v1.33.4@sha256:25a6018e48dfcaee478f4a59af81157a437f15e6e140bf103f85a2e7cd0cbbf2"
	frrImage  = "quay.io/frrouting/frr:9.1.0"
	namespace = "p2p-proof"
)

type object = map[string]any

type cluster struct {
	side, name, kubeconfig, node, nodeIP, podCIDR, prefix, vip, inner, loopback, podIP, cilium string
	asn, ciliumASN                                                                             int
}

type lab struct {
	t                                                                    *testing.T
	ctx                                                                  context.Context
	cancel                                                               context.CancelFunc
	root, repo, id, network, image, relay, volume, kind, arch, artifacts string
	externalChart                                                        string
	env, secrets                                                         []string
	clusters                                                             []*cluster
	containers, networks                                                 []string
}

func newLab(t *testing.T) *lab {
	t.Helper()
	deadline := time.Now().Add(27 * time.Minute)
	if d, ok := t.Deadline(); ok {
		deadline = d.Add(-3 * time.Minute)
	}
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	random := make([]byte, 6)
	if _, err := rand.Read(random); err != nil {
		t.Fatal(err)
	}
	id := hex.EncodeToString(random)
	root := t.TempDir()
	repo, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	l := &lab{t: t, ctx: ctx, cancel: cancel, root: root, repo: repo, id: id, network: "pv-frr-" + id, image: "pv-frr-vpn:" + id, relay: "pv-frr-relay-" + id, volume: "pv-frr-keys-" + id}
	for i, side := range []string{"a", "b"} {
		name := "pv-frr-" + side + "-" + id
		l.clusters = append(l.clusters, &cluster{side: side, name: name, kubeconfig: filepath.Join(root, side+".kubeconfig"), node: name + "-control-plane", podCIDR: fmt.Sprintf("10.%d.0.0/16", 240+i), vip: fmt.Sprintf("10.255.254.%d", i+1), inner: fmt.Sprintf("10.254.254.%d", i+1), loopback: fmt.Sprintf("10.254.253.%d", i+1), asn: 65101 + i, ciliumASN: 65001 + i})
	}
	for _, name := range []string{"HELM_CACHE_HOME", "HELM_CONFIG_HOME", "HELM_DATA_HOME"} {
		l.env = append(l.env, name+"="+filepath.Join(root, name))
	}
	if err := os.MkdirAll(filepath.Join(root, "cli-home"), 0700); err != nil {
		t.Fatal(err)
	}
	l.env = append(l.env, "KIND_EXPERIMENTAL_DOCKER_NETWORK="+l.network)
	if base := os.Getenv("P2PVPN_TEST_ARTIFACTS"); base != "" {
		l.artifacts = filepath.Join(base, id)
		if err := os.MkdirAll(l.artifacts, 0700); err != nil {
			t.Fatal(err)
		}
		t.Logf("Evidence: %s", l.artifacts)
	}
	t.Cleanup(func() {
		l.t = t
		cleanup, done := context.WithTimeout(context.Background(), 115*time.Second)
		defer done()
		if t.Failed() || l.artifacts != "" {
			evidence, stop := context.WithTimeout(cleanup, 25*time.Second)
			l.collect(evidence)
			stop()
		}
		clean := func(timeout time.Duration, name string, args ...string) {
			if name == "" {
				return
			}
			out, err := l.tryContext(cleanup, timeout, nil, name, args...)
			if err != nil && !strings.Contains(string(out), "No such") && !strings.Contains(string(out), "not found") {
				t.Errorf("owned-resource cleanup: %v", err)
			}
		}
		for _, c := range l.clusters {
			clean(25*time.Second, l.kind, "delete", "cluster", "--name", c.name, "--kubeconfig", c.kubeconfig)
		}
		for _, name := range []string{l.relay, l.relay + "-init"} {
			clean(8*time.Second, "docker", "rm", "-f", name)
		}
		for _, name := range l.containers {
			clean(8*time.Second, "docker", "rm", "-f", name)
		}
		for _, name := range l.networks {
			clean(8*time.Second, "docker", "network", "rm", name)
		}
		clean(8*time.Second, "docker", "volume", "rm", l.volume)
		clean(8*time.Second, "docker", "network", "rm", l.network)
		clean(8*time.Second, "docker", "image", "rm", l.image)
		verifyAbsent := func(args ...string) {
			out, err := l.tryContext(cleanup, 5*time.Second, nil, "docker", args...)
			if err != nil {
				t.Errorf("verify owned-resource cleanup: %v", err)
				return
			}
			if strings.TrimSpace(string(out)) != "" {
				t.Errorf("owned resources remain after cleanup (%v): %s", args, out)
			}
		}
		verifyAbsent("ps", "-aq", "--filter", "label=p2pvpn.test.run="+l.id)
		for _, c := range l.clusters {
			verifyAbsent("ps", "-aq", "--filter", "label=io.x-k8s.kind.cluster="+c.name)
		}
		verifyAbsent("network", "ls", "-q", "--filter", "label=p2pvpn.test.run="+l.id)
		verifyAbsent("volume", "ls", "-q", "--filter", "label=p2pvpn.test.run="+l.id)
		verifyAbsent("image", "ls", "-q", "--filter", "label=p2pvpn.test.run="+l.id)
		cancel()
	})
	if err := fs.WalkDir(fixtures, "testdata", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		target := filepath.Join(root, path)
		if d.IsDir() {
			return os.MkdirAll(target, 0700)
		}
		b, err := fixtures.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(target, b, 0600)
	}); err != nil {
		t.Fatal(err)
	}
	return l
}

func (l *lab) redact(s string) string {
	for _, secret := range l.secrets {
		s = strings.ReplaceAll(s, secret, "[REDACTED]")
	}
	return s
}
func (l *lab) command(ctx context.Context, name string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = l.repo
	cmd.Env = append(os.Environ(), l.env...)
	if name == "helm" || name == "kubectl" {
		cmd.Env = append(cmd.Env, "HOME="+filepath.Join(l.root, "cli-home"))
	}
	cmd.WaitDelay = 2 * time.Second
	return cmd
}
func (l *lab) tryContext(parent context.Context, timeout time.Duration, input []byte, name string, args ...string) ([]byte, error) {
	if name == "" {
		return nil, fmt.Errorf("tool not initialized")
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	cmd := l.command(ctx, name, args...)
	if input != nil {
		cmd.Stdin = bytes.NewReader(input)
	}
	b, err := cmd.CombinedOutput()
	if err != nil {
		return b, fmt.Errorf("%s %s: %w\n%s", name, l.redact(strings.Join(args, " ")), err, l.redact(string(b)))
	}
	return b, nil
}
func (l *lab) try(timeout time.Duration, input []byte, name string, args ...string) ([]byte, error) {
	return l.tryContext(l.ctx, timeout, input, name, args...)
}
func (l *lab) run(timeout time.Duration, input []byte, name string, args ...string) []byte {
	l.t.Helper()
	b, err := l.try(timeout, input, name, args...)
	if err != nil {
		l.t.Fatal(err)
	}
	return b
}
func (l *lab) stdout(timeout time.Duration, name string, args ...string) []byte {
	l.t.Helper()
	ctx, cancel := context.WithTimeout(l.ctx, timeout)
	defer cancel()
	cmd := l.command(ctx, name, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		l.t.Fatalf("%s: %v\n%s\n%s", name, err, l.redact(string(out)), l.redact(stderr.String()))
	}
	return out
}
func (l *lab) kubeargs(c *cluster, args ...string) []string {
	return append([]string{"--kubeconfig", c.kubeconfig, "--cache-dir", filepath.Join(l.root, "kubecache-"+c.side)}, args...)
}
func (l *lab) kube(c *cluster, args ...string) []byte {
	return l.run(2*time.Minute, nil, "kubectl", l.kubeargs(c, args...)...)
}
func (l *lab) exec(c *cluster, container string, args ...string) []byte {
	return l.kube(c, append([]string{"-n", namespace, "exec", "p2p-vpn-0", "-c", container, "--"}, args...)...)
}
func (l *lab) apply(c *cluster, value any) {
	l.run(time.Minute, mustJSON(l.t, value), "kubectl", l.kubeargs(c, "apply", "-f", "-")...)
}
func mustJSON(t *testing.T, value any) []byte {
	t.Helper()
	b, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func decode[T any](t *testing.T, b []byte) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatalf("JSON: %v\n%s", err, b)
	}
	return v
}
func (l *lab) save(name string, b []byte) {
	if l.artifacts != "" {
		if err := os.WriteFile(filepath.Join(l.artifacts, name), []byte(l.redact(string(b))), 0600); err != nil {
			l.t.Errorf("write evidence: %v", err)
		}
	}
}
func (l *lab) poll(label string, timeout time.Duration, condition func() (bool, string)) {
	l.t.Helper()
	ctx, cancel := context.WithTimeout(l.ctx, timeout)
	defer cancel()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	var detail string
	for {
		ok, d := condition()
		detail = d
		if ok {
			return
		}
		select {
		case <-ctx.Done():
			l.t.Fatalf("waiting for %s: %v\n%s", label, ctx.Err(), l.redact(detail))
		case <-ticker.C:
		}
	}
}

func (l *lab) prerequisites() {
	l.dockerPrerequisites()
	if chart := os.Getenv("P2PVPN_TEST_GATEWAY_CHART"); chart != "" {
		if !filepath.IsAbs(chart) {
			chart = filepath.Join(l.repo, chart)
		}
		info, err := os.Stat(chart)
		if err != nil || !info.IsDir() {
			l.t.Fatalf("P2PVPN_TEST_GATEWAY_CHART must name a chart directory: %s (%v)", chart, err)
		}
		l.externalChart = chart
		l.save("gateway-chart-path.txt", []byte(chart+"\n"))
	}
	for _, name := range []string{"kubectl", "helm"} {
		if _, err := exec.LookPath(name); err != nil {
			l.t.Fatalf("integration prerequisite %s: %v", name, err)
		}
	}
	bin := filepath.Join(l.root, "bin")
	if err := os.MkdirAll(bin, 0700); err != nil {
		l.t.Fatal(err)
	}
	l.env = append(l.env, "GOBIN="+bin)
	l.run(4*time.Minute, nil, "go", "install", "sigs.k8s.io/kind@v0.30.0")
	l.kind = filepath.Join(bin, "kind")
	if runtime.GOOS == "windows" {
		l.kind += ".exe"
	}
	l.save("versions.txt", append(l.run(20*time.Second, nil, l.kind, "version"), []byte("\nnode="+nodeImage+"\ncilium=1.18.3\nfrr="+frrImage+"\narch="+l.arch+"\n")...))
	l.save("kubectl-version.json", l.run(20*time.Second, nil, "kubectl", "version", "--client", "-o", "json"))
	l.save("helm-version.txt", l.run(20*time.Second, nil, "helm", "version", "--short"))
}

func (l *lab) dockerPrerequisites() {
	for _, name := range []string{"docker", "go"} {
		if _, err := exec.LookPath(name); err != nil {
			l.t.Fatalf("integration prerequisite %s: %v", name, err)
		}
	}
	info := decode[struct {
		OSType       string
		Architecture string
	}](l.t, l.run(20*time.Second, nil, "docker", "info", "--format", "{{json .}}"))
	if info.OSType != "linux" {
		l.t.Fatalf("Docker prerequisite: Linux daemon required, got %q", info.OSType)
	}
	switch info.Architecture {
	case "aarch64", "arm64":
		l.arch = "arm64"
	case "x86_64", "amd64":
		l.arch = "amd64"
	default:
		l.t.Fatalf("unsupported Docker architecture %q", info.Architecture)
	}
	l.save("docker-version.json", l.run(20*time.Second, nil, "docker", "version", "--format", "{{json .}}"))
	l.save("go-version.txt", l.run(20*time.Second, nil, "go", "version"))
}
func (l *lab) buildVPNImage() {
	imageDir := filepath.Join(l.root, "testdata/image")
	old := l.env
	l.env = append(append([]string{}, old...), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+l.arch)
	l.run(5*time.Minute, nil, "go", "build", "-o", filepath.Join(imageDir, "p2p-vpn"), "./cmd/p2p-vpn")
	l.env = old
	l.run(4*time.Minute, nil, "docker", "build", "--platform", "linux/"+l.arch, "--label", "p2pvpn.test.run="+l.id, "-t", l.image, imageDir)
	l.save("vpn-image-id.txt", l.run(20*time.Second, nil, "docker", "image", "inspect", l.image, "--format", "{{.Id}}"))
}

func (l *lab) build() {
	l.buildVPNImage()
	l.run(3*time.Minute, nil, "docker", "pull", "--platform", "linux/"+l.arch, frrImage)
	l.save("frr-image-digests.json", l.run(20*time.Second, nil, "docker", "image", "inspect", frrImage, "--format", "{{json .RepoDigests}}"))
}
func (l *lab) importImages(c *cluster) {
	ctx, cancel := context.WithTimeout(l.ctx, 3*time.Minute)
	defer cancel()
	producer := l.command(ctx, "docker", "save", l.image, frrImage)
	consumer := l.command(ctx, "docker", "exec", "--privileged", "-i", c.node, "ctr", "--namespace=k8s.io", "images", "import", "--platform", "linux/"+l.arch, "--digests", "--snapshotter=overlayfs", "-")
	reader, writer := io.Pipe()
	producer.Stdout = writer
	consumer.Stdin = reader
	var pe, ce bytes.Buffer
	producer.Stderr = &pe
	consumer.Stdout = &ce
	consumer.Stderr = &ce
	if err := consumer.Start(); err != nil {
		reader.Close()
		writer.Close()
		l.t.Fatal(err)
	}
	if err := producer.Start(); err != nil {
		reader.Close()
		writer.Close()
		consumer.Wait()
		l.t.Fatal(err)
	}
	imported := make(chan error, 1)
	go func() { err := consumer.Wait(); reader.CloseWithError(err); imported <- err }()
	pErr := producer.Wait()
	writer.CloseWithError(pErr)
	cErr := <-imported
	if pErr != nil || cErr != nil {
		l.t.Fatalf("stream image import: save=%v import=%v\n%s\n%s", pErr, cErr, l.redact(pe.String()), l.redact(ce.String()))
	}
}
func (l *lab) infrastructure() {
	l.run(time.Minute, nil, "docker", "network", "create", "--label", "p2pvpn.test.run="+l.id, l.network)
	l.run(time.Minute, nil, "docker", "volume", "create", "--label", "p2pvpn.test.run="+l.id, l.volume)
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		l.t.Fatal(err)
	}
	token := hex.EncodeToString(key)
	l.secrets = append(l.secrets, token)
	l.run(time.Minute, []byte(token), "docker", "run", "--rm", "--name", l.relay+"-init", "--label", "p2pvpn.test.run="+l.id, "-i", "-v", l.volume+":/state", "--entrypoint", "/bin/sh", l.image, "-ec", "umask 077; cat > /state/data.key")
	peer := strings.TrimSpace(string(l.stdout(time.Minute, "docker", "run", "--rm", "--name", l.relay+"-init", "--label", "p2pvpn.test.run="+l.id, "-v", l.volume+":/state", l.image, "-mode=relay", "-identity=/state/identity.key", "-data-dir=/state", "-print-peer-id")))
	if strings.ContainsAny(peer, " \n\t") || !strings.HasPrefix(peer, "Qm") && !strings.HasPrefix(peer, "12D3") {
		l.t.Fatalf("invalid relay peer ID output: %q", peer)
	}
	l.run(time.Minute, nil, "docker", "run", "-d", "--name", l.relay, "--label", "p2pvpn.test.run="+l.id, "--network", l.network, "-v", l.volume+":/state", l.image, "-mode=relay", "-port=4001", "-cluster="+l.network, "-identity=/state/identity.key", "-datakey=/state/data.key", "-data-dir=/state", "-no-browser")
	relayIP := strings.TrimSpace(string(l.run(20*time.Second, nil, "docker", "inspect", l.relay, "--format", "{{(index .NetworkSettings.Networks \""+l.network+"\").IPAddress}}")))
	if ip, err := netip.ParseAddr(relayIP); err != nil || !ip.Is4() {
		l.t.Fatalf("Docker relay lacks an allocated IPv4 address: %q", relayIP)
	}
	relayAddress := "/ip4/" + relayIP + "/tcp/4001/p2p/" + peer
	for i, c := range l.clusters {
		config := fmt.Sprintf("kind: Cluster\napiVersion: kind.x-k8s.io/v1alpha4\nnetworking:\n  disableDefaultCNI: true\n  podSubnet: %s\n  serviceSubnet: 10.%d.0.0/16\nnodes:\n- role: control-plane\n", c.podCIDR, 96+i)
		path := filepath.Join(l.root, "kind-"+c.side+".yaml")
		if err := os.WriteFile(path, []byte(config), 0600); err != nil {
			l.t.Fatal(err)
		}
		l.run(5*time.Minute, nil, l.kind, "create", "cluster", "--name", c.name, "--image", nodeImage, "--config", path, "--kubeconfig", c.kubeconfig, "--wait", "0s")
		c.nodeIP = strings.TrimSpace(string(l.run(20*time.Second, nil, "docker", "inspect", c.node, "--format", "{{(index .NetworkSettings.Networks \""+l.network+"\").IPAddress}}")))
		if _, err := netip.ParseAddr(c.nodeIP); err != nil {
			l.t.Fatal(err)
		}
		l.importImages(c)
		l.installCilium(c, i+1)
		l.apply(c, object{"apiVersion": "v1", "kind": "Namespace", "metadata": object{"name": namespace}})
		l.apply(c, object{"apiVersion": "v1", "kind": "Secret", "metadata": object{"name": "p2p-vpn", "namespace": namespace}, "type": "Opaque", "stringData": object{"token": token}})
		l.installGateway(c, relayAddress)
	}
	l.save("resources.json", mustJSON(l.t, object{"run_id": l.id, "network": l.network, "relay": l.relay, "volume": l.volume, "image": l.image, "clusters": []string{l.clusters[0].name, l.clusters[1].name}, "node_image": nodeImage, "cilium_version": "1.18.3", "frr_image": frrImage}))
}

func (l *lab) collect(ctx context.Context) {
	for _, c := range l.clusters {
		if _, err := os.Stat(c.kubeconfig); os.IsNotExist(err) {
			continue
		}
		for _, item := range []struct {
			name string
			args []string
		}{
			{"pods", []string{"get", "pods", "-A", "-o", "wide"}},
			{"events", []string{"get", "events", "-A", "--sort-by=.lastTimestamp"}},
			{"vpn", []string{"-n", namespace, "logs", "p2p-vpn-0", "-c", "p2p-vpn", "--tail=250"}},
			{"frr", []string{"-n", namespace, "logs", "p2p-vpn-0", "-c", "frr", "--tail=250"}},
			{"network", []string{"-n", namespace, "exec", "p2p-vpn-0", "-c", "frr", "--", "/bin/sh", "-ec", "ip -d link show; ip -o -4 address show; for file in /run/p2p-vpn-network/owner /run/p2p-vpn-network/tun-index /run/p2p-vpn-network/lo-index /run/p2p-vpn-network/vxlan-index; do printf '\\n%s: ' \"$file\"; cat \"$file\"; done"}},
		} {
			b, err := l.tryContext(ctx, 5*time.Second, nil, "kubectl", l.kubeargs(c, item.args...)...)
			if err != nil {
				b = append(b, []byte(err.Error())...)
			}
			l.save(c.side+"-"+item.name+".txt", b)
			if l.t.Failed() {
				l.t.Logf("%s %s:\n%s", c.side, item.name, l.redact(string(b)))
			}
		}
	}
}
