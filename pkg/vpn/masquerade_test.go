package vpn

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestMasqueradeDisabledPreservesNodeBehavior(t *testing.T) {
	credentialSandbox(t)
	cfg, _ := inlineCredentialConfig(t)
	cfg.ClusterID = "masquerade-default-off"
	cfg.Advertise = "10.77.0.0/24"
	cfg.CustomTun = NewChannelTun("default-off", nil)
	cfg.DryRun = true
	prefixes, err := validateMasqueradeConfig(cfg)
	if err != nil || prefixes != nil {
		t.Fatalf("disabled masquerade changed configuration: %v, %v", prefixes, err)
	}
	// This is an ordinary complete node lifecycle, including on platforms and
	// unprivileged Linux hosts where opening nftables would fail.
	node := NewNode(cfg)
	t.Cleanup(func() {
		if err := node.Stop(); err != nil {
			t.Error(err)
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := node.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if node.masquerade != nil {
		t.Fatal("default-off node acquired NAT cleanup state")
	}
	if err := node.Stop(); err != nil {
		t.Fatal(err)
	}
	cfg.Advertise = "not-a-cidr,2001:db8::/64"
	if prefixes, err := validateMasqueradeConfig(cfg); err != nil || prefixes != nil {
		t.Fatalf("disabled masquerade parsed advertisements: %v, %v", prefixes, err)
	}
}

func TestMasqueradeRejectsInvalidStartupBeforeCredentialsOrTun(t *testing.T) {
	credentialSandbox(t)
	base, _ := inlineCredentialConfig(t)
	base.Masquerade, base.Advertise = true, "10.0.0.0/24"
	cases := []struct {
		name      string
		configure func(*NodeConfig)
	}{
		{"relay", func(c *NodeConfig) { c.Mode = "relay" }},
		{"dry-run", func(c *NodeConfig) { c.DryRun = true }},
		{"custom", func(c *NodeConfig) { c.CustomTun = NewChannelTun("custom", nil) }},
		{"no-advertisement", func(c *NodeConfig) { c.Advertise = "" }},
		{"blank-advertisement", func(c *NodeConfig) { c.Advertise = "  " }},
		{"invalid-cidr", func(c *NodeConfig) { c.Advertise = "10.0.0.0/33" }},
		{"bare-address", func(c *NodeConfig) { c.Advertise = "10.0.0.1" }},
		{"empty-component", func(c *NodeConfig) { c.Advertise = "10.0.0.0/24," }},
		{"ipv6", func(c *NodeConfig) { c.Advertise = "2001:db8::/64" }},
		{"ipv4-mapped-ipv6", func(c *NodeConfig) { c.Advertise = "::ffff:10.0.0.0/120" }},
		{"mixed-ipv6", func(c *NodeConfig) { c.Advertise = "10.0.0.0/24,::/0" }},
	}
	if !masqueradeSupported {
		cases = cases[:1]
		cases[0].name = "unsupported-platform"
		cases[0].configure = func(*NodeConfig) {}
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "not-created")
			cfg := base
			cfg.DataDir = root
			tc.configure(&cfg)
			node := NewNode(cfg)
			err := node.Start(context.Background())
			if err == nil {
				t.Fatal("invalid masquerade configuration started a node")
			}
			if node.Host != nil || node.RoutingTable != nil || node.masquerade != nil {
				t.Fatal("invalid masquerade reached startup resource creation")
			}
			if _, err := os.Stat(root); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("invalid masquerade touched credential root: %v", err)
			}
			if cfg.CustomTun != nil {
				closed := make(chan error, 1)
				go func() {
					_, err := cfg.CustomTun.Read(make([]byte, 64))
					closed <- err
				}()
				select {
				case err := <-closed:
					if err != io.EOF {
						t.Fatalf("rejected adopted adapter read = %v; want EOF", err)
					}
				case <-time.After(time.Second):
					_ = cfg.CustomTun.Close()
					t.Fatal("rejected adopted adapter was not closed")
				}
			}
		})
	}
}

func TestMasqueradeCanonicalIPv4Advertisements(t *testing.T) {
	if !masqueradeSupported {
		t.Skip("IPv4 normalization requires the native Linux gateway mode")
	}
	cfg := NodeConfig{Masquerade: true, Mode: "endpoint", Advertise: " 10.77.0.19/24,10.77.0.0/24, 192.0.2.17/32,0.0.0.0/0 "}
	prefixes, err := validateMasqueradeConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"10.77.0.0/24", "192.0.2.17/32", "0.0.0.0/0"}
	if len(prefixes) != len(want) {
		t.Fatalf("canonical advertisements = %v", prefixes)
	}
	for i, prefix := range prefixes {
		if prefix.String() != want[i] {
			t.Fatalf("prefix %d = %s; want %s", i, prefix, want[i])
		}
	}
}

// This stateful model implements the atomic kernel operations, not expression
// inspection. Assertions below observe active owned NAT and surviving foreign
// resources after successful, failed, raced and repeated lifecycle operations.
type modelMasqueradeBackend struct {
	state              masqueradeSnapshot
	name               string
	owner              []byte
	snapshots          int
	ruleDeletes        int
	emptyDeletes       int
	installErr         error
	commitDespiteError bool
	rulesErr           error
	emptyErr           error
	failSnapshot       int
	snapshotErr        error
	foreignObjects     bool
	beforeRules        func()
	beforeEmpty        func()
}

func (b *modelMasqueradeBackend) install(name, tun string, owner []byte, prefixes []netip.Prefix) error {
	b.name = name
	if b.state.table != 0 {
		return fmt.Errorf("exclusive table already exists")
	}
	if b.installErr != nil && !b.commitDespiteError {
		return b.installErr
	}
	b.owner = append([]byte(nil), owner...)
	b.state = masqueradeSnapshot{generation: 1, table: 50, chains: []masqueradeChain{{name: masqueradeChainName, handle: 51}}}
	for i := range prefixes {
		b.state.rules = append(b.state.rules, masqueradeRule{chain: masqueradeChainName, handle: uint64(52 + i), owner: append([]byte(nil), owner...)})
	}
	return b.installErr
}

func (b *modelMasqueradeBackend) snapshot(name string) (masqueradeSnapshot, error) {
	b.snapshots++
	if b.snapshots == b.failSnapshot {
		return masqueradeSnapshot{}, b.snapshotErr
	}
	if name != b.name {
		return masqueradeSnapshot{}, fmt.Errorf("unexpected table %s", name)
	}
	snapshot := b.state
	snapshot.chains = append([]masqueradeChain(nil), b.state.chains...)
	snapshot.rules = append([]masqueradeRule(nil), b.state.rules...)
	return snapshot, nil
}

func (b *modelMasqueradeBackend) deleteRules(name string, snapshot masqueradeSnapshot, rules []masqueradeRule) error {
	b.ruleDeletes++
	if b.beforeRules != nil {
		b.beforeRules()
	}
	if name != b.name || snapshot.generation != b.state.generation || snapshot.table != b.state.table {
		return fmt.Errorf("generation guard rejected changed state")
	}
	if b.rulesErr != nil {
		return b.rulesErr
	}
	var keep []masqueradeRule
	for _, current := range b.state.rules {
		remove := false
		for _, target := range rules {
			if target.chain == current.chain && target.handle == current.handle {
				remove = true
			}
		}
		if !remove {
			keep = append(keep, current)
		}
	}
	b.state.rules = keep
	b.state.generation++
	return nil
}

func (b *modelMasqueradeBackend) deleteEmpty(name string, snapshot masqueradeSnapshot, chain, table uint64) error {
	b.emptyDeletes++
	if b.beforeEmpty != nil {
		b.beforeEmpty()
	}
	if name != b.name || snapshot.generation != b.state.generation || snapshot.table != b.state.table {
		return fmt.Errorf("generation guard rejected changed state")
	}
	if b.emptyErr != nil {
		return b.emptyErr
	}
	var keep []masqueradeChain
	for _, current := range b.state.chains {
		if current.handle == chain {
			for _, rule := range b.state.rules {
				if rule.chain == current.name {
					return fmt.Errorf("nonrecursive chain delete rejected foreign rule")
				}
			}
		} else {
			keep = append(keep, current)
		}
	}
	if table != 0 {
		if table != b.state.table || len(keep) != 0 || len(b.state.rules) != 0 || b.foreignObjects {
			return fmt.Errorf("nonrecursive table delete rejected foreign contents")
		}
		b.state.table = 0
	}
	b.state.chains = keep
	b.state.generation++
	return nil
}

func newModelMasquerade(t *testing.T) (*masquerade, *modelMasqueradeBackend) {
	t.Helper()
	backend := &modelMasqueradeBackend{}
	prefixes := []netip.Prefix{netip.MustParsePrefix("10.77.0.0/24"), netip.MustParsePrefix("192.0.2.0/24")}
	nat, err := newMasquerade(backend, "tun7", prefixes)
	if err != nil {
		t.Fatal(err)
	}
	return nat, backend
}

func ownedModelRules(backend *modelMasqueradeBackend) int {
	count := 0
	for _, rule := range backend.state.rules {
		if bytes.Equal(rule.owner, backend.owner) {
			count++
		}
	}
	return count
}

func TestMasqueradeOwnedLifecycleAndConcurrentStop(t *testing.T) {
	nat, backend := newModelMasquerade(t)
	closed := 0
	tun := &masqueradeStopTun{TunInterface: NewChannelTun("ordered", nil), onClose: func() {
		closed++
		if ownedModelRules(backend) != 0 {
			t.Error("TUN closed before owned NAT rules were removed")
		}
	}}
	node := &Node{Tun: tun, masquerade: nat}
	var workers sync.WaitGroup
	for range 8 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			if err := node.Stop(); err != nil {
				t.Error(err)
			}
		}()
	}
	workers.Wait()
	if err := nat.Close(); err != nil {
		t.Fatal(err)
	}
	if backend.state.table != 0 || len(backend.state.chains) != 0 || len(backend.state.rules) != 0 || backend.ruleDeletes != 1 || backend.emptyDeletes != 1 || closed != 1 {
		t.Fatalf("cleanup state=%+v ruleDeletes=%d emptyDeletes=%d tunCloses=%d", backend.state, backend.ruleDeletes, backend.emptyDeletes, closed)
	}
}

type masqueradeStopTun struct {
	TunInterface
	onClose func()
}

func (t *masqueradeStopTun) Close() error {
	t.onClose()
	return t.TunInterface.Close()
}

func TestMasqueradeStartupFailuresRollBackCommittedOwnership(t *testing.T) {
	lostAck := errors.New("lost install acknowledgement")
	snapshotFailure := errors.New("snapshot unavailable")
	for _, tc := range []struct {
		name    string
		backend *modelMasqueradeBackend
		want    error
	}{
		{"atomic-install-rejected", &modelMasqueradeBackend{installErr: lostAck}, lostAck},
		{"committed-lost-ack", &modelMasqueradeBackend{installErr: lostAck, commitDespiteError: true}, lostAck},
		{"ownership-query-failed", &modelMasqueradeBackend{failSnapshot: 1, snapshotErr: snapshotFailure}, snapshotFailure},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nat, err := newMasquerade(tc.backend, "tun7", []netip.Prefix{netip.MustParsePrefix("10.77.0.0/24")})
			if nat != nil || !errors.Is(err, tc.want) {
				t.Fatalf("newMasquerade = %v, %v", nat, err)
			}
			if tc.backend.state.table != 0 || len(tc.backend.state.rules) != 0 {
				t.Fatalf("failed startup left NAT state: %+v", tc.backend.state)
			}
		})
	}
	backend := &modelMasqueradeBackend{installErr: lostAck, commitDespiteError: true, rulesErr: errors.New("rollback denied")}
	_, err := newMasquerade(backend, "tun7", []netip.Prefix{netip.MustParsePrefix("10.77.0.0/24")})
	if !errors.Is(err, lostAck) || !errors.Is(err, backend.rulesErr) || ownedModelRules(backend) != 1 {
		t.Fatalf("rollback failure did not report original error and retained active ownership: %v, %+v", err, backend.state)
	}
}

func TestMasqueradeForeignStatePreservedAfterOwnedRulesRemoved(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*modelMasqueradeBackend)
	}{
		{"foreign-rule", func(b *modelMasqueradeBackend) {
			b.state.rules = append(b.state.rules, masqueradeRule{chain: masqueradeChainName, handle: 99, owner: []byte("administrator")})
		}},
		{"foreign-chain", func(b *modelMasqueradeBackend) {
			b.state.chains = append(b.state.chains, masqueradeChain{name: "administrator", handle: 99})
			b.state.rules = append(b.state.rules, masqueradeRule{chain: "administrator", handle: 100, owner: []byte("administrator")})
		}},
		{"foreign-object", func(b *modelMasqueradeBackend) { b.foreignObjects = true }},
		{"foreign-chain-race", func(b *modelMasqueradeBackend) {
			b.beforeEmpty = func() {
				b.state.chains = append(b.state.chains, masqueradeChain{name: "administrator", handle: 99})
				b.state.generation++
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nat, backend := newModelMasquerade(t)
			tc.mutate(backend)
			backend.state.generation++
			err := nat.Close()
			if err == nil {
				t.Fatalf("cleanup did not explain preserved foreign state: %v", err)
			}
			if ownedModelRules(backend) != 0 || backend.state.table == 0 {
				t.Fatalf("cleanup left owned NAT or removed foreign table: %+v", backend.state)
			}
			for _, rule := range backend.state.rules {
				if string(rule.owner) != "administrator" {
					t.Fatalf("unexpected surviving rule: %+v", rule)
				}
			}
			queries := backend.snapshots
			if again := nat.Close(); again != err || backend.snapshots != queries {
				t.Fatal("Close was not idempotent after preserving foreign state")
			}
		})
	}
}

func TestMasqueradeDoesNotAdoptRecreatedOrUnprovenState(t *testing.T) {
	t.Run("recreated-table", func(t *testing.T) {
		nat, backend := newModelMasquerade(t)
		backend.state.table++
		backend.state.generation++
		backend.state.rules = []masqueradeRule{{chain: masqueradeChainName, handle: 52, owner: []byte("administrator")}}
		if err := nat.Close(); err == nil || backend.ruleDeletes != 0 || backend.emptyDeletes != 0 || len(backend.state.rules) != 1 {
			t.Fatalf("adopted replacement table: %v, %+v", err, backend.state)
		}
	})
	t.Run("recreated-chain", func(t *testing.T) {
		nat, backend := newModelMasquerade(t)
		backend.state.chains[0].handle++
		backend.state.rules = nil
		backend.state.generation++
		if err := nat.Close(); err == nil || backend.emptyDeletes != 0 || len(backend.state.chains) != 1 {
			t.Fatalf("removed recreated foreign chain: %v, %+v", err, backend.state)
		}
	})
	t.Run("same-handle-different-marker", func(t *testing.T) {
		nat, backend := newModelMasquerade(t)
		for i := range backend.state.rules {
			backend.state.rules[i].owner = []byte("administrator")
		}
		if err := nat.Close(); err == nil || backend.ruleDeletes != 0 || len(backend.state.rules) != 2 {
			t.Fatalf("removed rule without ownership marker: %v, %+v", err, backend.state)
		}
	})
	t.Run("copied-marker-unrecorded-handle", func(t *testing.T) {
		nat, backend := newModelMasquerade(t)
		backend.state.rules = append(backend.state.rules, masqueradeRule{chain: masqueradeChainName, handle: 1000, owner: backend.owner})
		if err := nat.Close(); err == nil || len(backend.state.rules) != 1 || backend.state.rules[0].handle != 1000 {
			t.Fatalf("claimed an unrecorded rule as owned: %v, %+v", err, backend.state)
		}
	})
	t.Run("exclusive-name-collision", func(t *testing.T) {
		backend := &modelMasqueradeBackend{state: masqueradeSnapshot{table: 99, generation: 1, chains: []masqueradeChain{{name: "administrator", handle: 100}}}}
		_, err := newMasquerade(backend, "tun7", []netip.Prefix{netip.MustParsePrefix("10.77.0.0/24")})
		if err == nil || backend.ruleDeletes != 0 || backend.emptyDeletes != 0 || backend.state.table != 99 {
			t.Fatalf("exclusive collision touched foreign state: %v, %+v", err, backend.state)
		}
	})
	t.Run("admin-already-deleted-rules", func(t *testing.T) {
		nat, backend := newModelMasquerade(t)
		backend.state.rules = nil
		if err := nat.Close(); err != nil || backend.state.table != 0 {
			t.Fatalf("failed to clean original empty containers: %v, %+v", err, backend.state)
		}
	})
}

func TestMasqueradeRuleDeletionRaceAndCleanupErrorsRemainVisible(t *testing.T) {
	nat, backend := newModelMasquerade(t)
	backend.beforeRules = func() {
		backend.state.table++
		backend.state.generation++
		backend.state.rules = []masqueradeRule{{chain: masqueradeChainName, handle: 52, owner: []byte("administrator")}}
	}
	err := nat.Close()
	if err == nil || backend.emptyDeletes != 0 || len(backend.state.rules) != 1 {
		t.Fatalf("rule delete raced into foreign table: %v, %+v", err, backend.state)
	}
	nat, backend = newModelMasquerade(t)
	backend.rulesErr = errors.New("permission denied")
	closeTun := false
	node := &Node{masquerade: nat, Tun: &masqueradeStopTun{TunInterface: NewChannelTun("cleanup-failure", nil), onClose: func() { closeTun = true }}}
	err = node.Stop()
	if !errors.Is(err, backend.rulesErr) || !closeTun || ownedModelRules(backend) != 2 || backend.emptyDeletes != 0 {
		t.Fatalf("Stop hid failed cleanup or skipped TUN closure: %v, %+v", err, backend.state)
	}
	if node.Stop() != err {
		t.Fatal("Stop did not retain its cleanup error")
	}
}
