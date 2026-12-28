package vpn

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
)

const masqueradeTablePrefix = "p2pvpn_"
const masqueradeChainName = "postrouting"

// validateMasqueradeConfig runs before credentials or TUN creation. Disabled
// masquerading deliberately does not parse advertisements or open netfilter.
func validateMasqueradeConfig(cfg NodeConfig) ([]netip.Prefix, error) {
	if !cfg.Masquerade {
		return nil, nil
	}
	if !masqueradeSupported {
		return nil, fmt.Errorf("masquerade requires native Linux (not Android); disable masquerade on this platform")
	}
	if cfg.Mode != "endpoint" {
		return nil, fmt.Errorf("masquerade requires endpoint mode with advertised IPv4 subnets")
	}
	if cfg.DryRun {
		return nil, fmt.Errorf("masquerade cannot be used with dry-run; use a real Linux TUN or disable masquerade")
	}
	if cfg.CustomTun != nil {
		return nil, fmt.Errorf("masquerade cannot be used with a custom TUN adapter; use the native Linux TUN or disable masquerade")
	}
	if strings.TrimSpace(cfg.Advertise) == "" {
		return nil, fmt.Errorf("masquerade requires at least one explicitly advertised IPv4 CIDR")
	}
	var prefixes []netip.Prefix
	seen := make(map[netip.Prefix]struct{})
	for _, value := range strings.Split(cfg.Advertise, ",") {
		value = strings.TrimSpace(value)
		prefix, err := netip.ParsePrefix(value)
		if err != nil || !prefix.Addr().Is4() {
			return nil, fmt.Errorf("masquerade advertisement %q must be an IPv4 CIDR (IPv6 is unsupported)", value)
		}
		prefix = prefix.Masked()
		if _, exists := seen[prefix]; !exists {
			seen[prefix] = struct{}{}
			prefixes = append(prefixes, prefix)
		}
	}
	return prefixes, nil
}

// The backend is deliberately private: it exposes the three kernel transactions
// and an ownership snapshot, not a second general firewall API. Native cleanup
// guards every transaction with the snapshot's generation ID and uses kernel
// handles, so a same-name replacement is not adopted or recursively flushed.
type masqueradeBackend interface {
	install(table, tun string, owner []byte, prefixes []netip.Prefix) error
	snapshot(table string) (masqueradeSnapshot, error)
	deleteRules(table string, snapshot masqueradeSnapshot, rules []masqueradeRule) error
	deleteEmpty(table string, snapshot masqueradeSnapshot, chain, tableHandle uint64) error
}

type masqueradeRule struct {
	chain  string
	handle uint64
	owner  []byte
}

type masqueradeChain struct {
	name   string
	handle uint64
}

type masqueradeSnapshot struct {
	generation uint32
	table      uint64 // Zero means the table no longer exists.
	chains     []masqueradeChain
	rules      []masqueradeRule
}

type masquerade struct {
	backend     masqueradeBackend
	table       string
	owner       []byte
	tableHandle uint64
	chainHandle uint64
	rules       map[uint64]struct{}
	once        sync.Once
	closeErr    error
}

func newMasquerade(backend masqueradeBackend, tun string, prefixes []netip.Prefix) (*masquerade, error) {
	if tun == "" || len(tun) >= 16 || strings.IndexByte(tun, 0) >= 0 {
		return nil, fmt.Errorf("masquerade requires a valid native Linux TUN interface name, got %q", tun)
	}
	if len(prefixes) == 0 {
		return nil, fmt.Errorf("masquerade requires at least one advertised IPv4 CIDR")
	}
	var nonce [16]byte
	var owner [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, fmt.Errorf("generate private masquerade table name: %w", err)
	}
	if _, err := rand.Read(owner[:]); err != nil {
		return nil, fmt.Errorf("generate masquerade ownership token: %w", err)
	}
	m := &masquerade{
		backend: backend,
		table:   masqueradeTablePrefix + hex.EncodeToString(nonce[:]),
		owner:   owner[:],
	}
	if err := backend.install(m.table, tun, m.owner, prefixes); err != nil {
		// A lost acknowledgement can mean that the atomic batch committed.
		// Roll back only token-proven state, never a colliding foreign table.
		return nil, errors.Join(fmt.Errorf("install IPv4 masquerade (requires CAP_NET_ADMIN and kernel nftables NAT support): %w", err), m.Close())
	}
	snapshot, err := backend.snapshot(m.table)
	if err == nil {
		err = m.recordOwnership(snapshot, len(prefixes))
	}
	if err != nil {
		return nil, errors.Join(fmt.Errorf("confirm installed masquerade ownership: %w", err), m.Close())
	}
	return m, nil
}

func (m *masquerade) recordOwnership(snapshot masqueradeSnapshot, expected int) error {
	if snapshot.table == 0 {
		return fmt.Errorf("private table %s disappeared during startup", m.table)
	}
	var chain uint64
	for _, candidate := range snapshot.chains {
		if candidate.name == masqueradeChainName {
			chain = candidate.handle
		}
	}
	rules := make(map[uint64]struct{}, expected)
	for _, rule := range snapshot.rules {
		if rule.chain == masqueradeChainName && rule.handle != 0 && bytes.Equal(rule.owner, m.owner) {
			rules[rule.handle] = struct{}{}
		}
	}
	if chain == 0 || len(rules) != expected {
		return fmt.Errorf("private table %s has %d ownership-marked rules; expected %d in its original chain", m.table, len(rules), expected)
	}
	m.tableHandle, m.chainHandle, m.rules = snapshot.table, chain, rules
	return nil
}

func (m *masquerade) Close() error {
	m.once.Do(func() { m.closeErr = m.close() })
	return m.closeErr
}

func (m *masquerade) close() error {
	snapshot, err := m.backend.snapshot(m.table)
	if err != nil {
		return fmt.Errorf("inspect masquerade table %s for cleanup: %w", m.table, err)
	}
	if snapshot.table == 0 {
		return nil // An administrator already removed it.
	}
	if m.tableHandle != 0 && snapshot.table != m.tableHandle {
		return fmt.Errorf("preserving recreated foreign masquerade table %s: kernel handle changed", m.table)
	}
	var owned []masqueradeRule
	for _, rule := range snapshot.rules {
		if !bytes.Equal(rule.owner, m.owner) || rule.handle == 0 {
			continue
		}
		if m.rules != nil {
			if _, recorded := m.rules[rule.handle]; !recorded {
				continue
			}
		}
		owned = append(owned, rule)
	}
	// On an uncertain startup acknowledgement the opaque token is the only
	// available proof. Without it, do not adopt an empty same-name table.
	if m.tableHandle == 0 {
		if len(owned) == 0 {
			return fmt.Errorf("preserving unproven foreign masquerade table %s: no ownership marker remains", m.table)
		}
		m.tableHandle = snapshot.table
		for _, chain := range snapshot.chains {
			if chain.name == masqueradeChainName {
				m.chainHandle = chain.handle
			}
		}
	}
	if len(owned) > 0 {
		if err := m.backend.deleteRules(m.table, snapshot, owned); err != nil {
			return fmt.Errorf("remove owned masquerade rules from %s: %w", m.table, err)
		}
	}
	// This is a separate transaction: a foreign chain/rule added while empty
	// containers are being removed cannot roll back removal of active NAT.
	snapshot, err = m.backend.snapshot(m.table)
	if err != nil {
		return fmt.Errorf("owned NAT removed; inspect empty masquerade table %s: %w", m.table, err)
	}
	if snapshot.table == 0 {
		return nil
	}
	if snapshot.table != m.tableHandle {
		return fmt.Errorf("owned NAT removed; preserving recreated foreign table %s", m.table)
	}
	var chain uint64
	foreign := len(snapshot.rules) != 0
	for _, candidate := range snapshot.chains {
		if candidate.name == masqueradeChainName && candidate.handle == m.chainHandle {
			chain = candidate.handle
			for _, rule := range snapshot.rules {
				if rule.chain == candidate.name {
					chain = 0 // Never recursively delete even an ownership-marked rule.
				}
			}
		} else {
			foreign = true
		}
	}
	table := m.tableHandle
	if foreign {
		table = 0
	}
	if chain != 0 || table != 0 {
		if err := m.backend.deleteEmpty(m.table, snapshot, chain, table); err != nil {
			return fmt.Errorf("owned NAT removed; preserving nonempty or changed masquerade containers %s: %w", m.table, err)
		}
	}
	if foreign {
		return fmt.Errorf("owned NAT removed; preserving foreign rules or chains in masquerade table %s", m.table)
	}
	return nil
}
