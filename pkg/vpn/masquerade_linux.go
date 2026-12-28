//go:build linux && !android

package vpn

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

const masqueradeSupported = true

// NFTA_TABLE_HANDLE is part of Linux's stable nf_tables UAPI (attribute 4),
// but is absent from the pinned x/sys/unix generated constants.
const masqueradeTableHandleAttr = 4

type nativeMasqueradeBackend struct{}

func installNodeMasquerade(tun string, prefixes []netip.Prefix) (*masquerade, error) {
	return newMasquerade(nativeMasqueradeBackend{}, tun, prefixes)
}

func (nativeMasqueradeBackend) install(name, tun string, owner []byte, prefixes []netip.Prefix) error {
	device, err := net.InterfaceByName(tun)
	if err != nil {
		return fmt.Errorf("resolve native masquerade TUN %s: %w", tun, err)
	}
	// Bind the device instance, not its reusable name: orphaned rules after a
	// crash must not start matching a later default-off TUN named tun0.
	var ifindex [4]byte
	binary.NativeEndian.PutUint32(ifindex[:], uint32(device.Index))
	conn := &nftables.Conn{}
	// v0.3.0 CreateTable uses NLM_F_EXCL. The kernel rejects an existing
	// name and creates a missing table, making this whole batch exclusive.
	table := conn.CreateTable(&nftables.Table{Name: name, Family: nftables.TableFamilyIPv4})
	chain := conn.AddChain(&nftables.Chain{
		Name: masqueradeChainName, Table: table, Type: nftables.ChainTypeNAT,
		Hooknum: nftables.ChainHookPostrouting, Priority: nftables.ChainPriorityNATSource,
	})
	for _, prefix := range prefixes {
		address := prefix.Addr().As4()
		var mask [4]byte
		binary.BigEndian.PutUint32(mask[:], ^uint32(0)<<uint(32-prefix.Bits()))
		conn.AddRule(&nftables.Rule{
			Table: table, Chain: chain, UserData: owner,
			Exprs: []expr.Any{
				&expr.Meta{Key: expr.MetaKeyIIF, Register: 1},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ifindex[:]},
				&expr.Meta{Key: expr.MetaKeyOIF, Register: 1},
				&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: ifindex[:]},
				&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: 16, Len: 4},
				&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4, Mask: mask[:], Xor: []byte{0, 0, 0, 0}},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: address[:]},
				&expr.Masq{},
			},
		})
	}
	return conn.Flush()
}

// nftables v0.3.0 does not expose table/chain handles or generation-guarded,
// nonrecursive deletion. These small native netlink helpers fill only that
// ownership gap; rule construction and installation use the upstream library.
// In particular DelTable must not be used: it recursively flushes foreign data.
func (nativeMasqueradeBackend) snapshot(name string) (masqueradeSnapshot, error) {
	conn, err := netlink.Dial(unix.NETLINK_NETFILTER, nil)
	if err != nil {
		return masqueradeSnapshot{}, err
	}
	defer conn.Close()
	generation, err := masqueradeGeneration(conn)
	if err != nil {
		return masqueradeSnapshot{}, err
	}
	snapshot := masqueradeSnapshot{generation: generation}
	messages, err := masqueradeQuery(conn, unix.NFT_MSG_GETTABLE, netlink.Request,
		netlink.Attribute{Type: unix.NFTA_TABLE_NAME, Data: []byte(name + "\x00")})
	if errors.Is(err, unix.ENOENT) {
		return snapshot, nil
	}
	if err != nil {
		return snapshot, err
	}
	if len(messages) != 1 {
		return snapshot, fmt.Errorf("expected one private table, got %d", len(messages))
	}
	ad, err := masqueradeAttributes(messages[0])
	if err != nil {
		return snapshot, err
	}
	for ad.Next() {
		if ad.Type() == masqueradeTableHandleAttr {
			snapshot.table = ad.Uint64()
		}
	}
	if err := ad.Err(); err != nil {
		return snapshot, err
	}
	if snapshot.table == 0 {
		return snapshot, fmt.Errorf("kernel did not return a table handle; refusing unsafe masquerade ownership")
	}
	messages, err = masqueradeQuery(conn, unix.NFT_MSG_GETCHAIN, netlink.Request|netlink.Dump)
	if err != nil {
		return snapshot, err
	}
	for _, message := range messages {
		ad, err := masqueradeAttributes(message)
		if err != nil {
			return snapshot, err
		}
		var table string
		var chain masqueradeChain
		for ad.Next() {
			switch ad.Type() {
			case unix.NFTA_CHAIN_TABLE:
				table = ad.String()
			case unix.NFTA_CHAIN_NAME:
				chain.name = ad.String()
			case unix.NFTA_CHAIN_HANDLE:
				chain.handle = ad.Uint64()
			}
		}
		if err := ad.Err(); err != nil {
			return snapshot, err
		}
		if table == name {
			if chain.handle == 0 {
				return snapshot, fmt.Errorf("kernel did not return chain handle for %s", chain.name)
			}
			snapshot.chains = append(snapshot.chains, chain)
		}
	}
	for _, chain := range snapshot.chains {
		messages, err := masqueradeQuery(conn, unix.NFT_MSG_GETRULE, netlink.Request|netlink.Dump,
			netlink.Attribute{Type: unix.NFTA_RULE_TABLE, Data: []byte(name + "\x00")},
			netlink.Attribute{Type: unix.NFTA_RULE_CHAIN, Data: []byte(chain.name + "\x00")})
		if err != nil {
			return snapshot, err
		}
		for _, message := range messages {
			ad, err := masqueradeAttributes(message)
			if err != nil {
				return snapshot, err
			}
			var table string
			var rule masqueradeRule
			for ad.Next() {
				switch ad.Type() {
				case unix.NFTA_RULE_TABLE:
					table = ad.String()
				case unix.NFTA_RULE_CHAIN:
					rule.chain = ad.String()
				case unix.NFTA_RULE_HANDLE:
					rule.handle = ad.Uint64()
				case unix.NFTA_RULE_USERDATA:
					rule.owner = ad.Bytes()
				}
			}
			if err := ad.Err(); err != nil {
				return snapshot, err
			}
			if table == name && rule.chain == chain.name {
				snapshot.rules = append(snapshot.rules, rule)
			}
		}
	}
	current, err := masqueradeGeneration(conn)
	if err != nil {
		return snapshot, err
	}
	if current != generation {
		return snapshot, fmt.Errorf("nftables generation changed during ownership inspection; preserving changed state")
	}
	return snapshot, nil
}

func (nativeMasqueradeBackend) deleteRules(name string, snapshot masqueradeSnapshot, rules []masqueradeRule) error {
	messages := make([]netlink.Message, 0, len(rules))
	for _, rule := range rules {
		message, err := masqueradeMessage(unix.NFT_MSG_DELRULE, netlink.Request|netlink.Acknowledge,
			netlink.Attribute{Type: unix.NFTA_RULE_TABLE, Data: []byte(name + "\x00")},
			netlink.Attribute{Type: unix.NFTA_RULE_CHAIN, Data: []byte(rule.chain + "\x00")},
			netlink.Attribute{Type: unix.NFTA_RULE_HANDLE, Data: masqueradeUint64(rule.handle)})
		if err != nil {
			return err
		}
		messages = append(messages, message)
	}
	return masqueradeBatch(snapshot.generation, messages)
}

func (nativeMasqueradeBackend) deleteEmpty(name string, snapshot masqueradeSnapshot, chain, tableHandle uint64) error {
	var messages []netlink.Message
	if chain != 0 {
		message, err := masqueradeMessage(unix.NFT_MSG_DELCHAIN, netlink.Request|netlink.Acknowledge|netlink.HeaderFlags(unix.NLM_F_NONREC),
			netlink.Attribute{Type: unix.NFTA_CHAIN_TABLE, Data: []byte(name + "\x00")},
			netlink.Attribute{Type: unix.NFTA_CHAIN_HANDLE, Data: masqueradeUint64(chain)})
		if err != nil {
			return err
		}
		messages = append(messages, message)
	}
	if tableHandle != 0 {
		message, err := masqueradeMessage(unix.NFT_MSG_DELTABLE, netlink.Request|netlink.Acknowledge|netlink.HeaderFlags(unix.NLM_F_NONREC),
			netlink.Attribute{Type: masqueradeTableHandleAttr, Data: masqueradeUint64(tableHandle)})
		if err != nil {
			return err
		}
		messages = append(messages, message)
	}
	return masqueradeBatch(snapshot.generation, messages)
}

func masqueradeUint64(value uint64) []byte {
	var data [8]byte
	binary.BigEndian.PutUint64(data[:], value)
	return data[:]
}

func masqueradeMessage(kind uint16, flags netlink.HeaderFlags, attrs ...netlink.Attribute) (netlink.Message, error) {
	data, err := netlink.MarshalAttributes(attrs)
	if err != nil {
		return netlink.Message{}, err
	}
	return netlink.Message{
		Header: netlink.Header{Type: netlink.HeaderType(unix.NFNL_SUBSYS_NFTABLES<<8 | kind), Flags: flags},
		Data:   append([]byte{unix.NFPROTO_IPV4, unix.NFNETLINK_V0, 0, 0}, data...),
	}, nil
}

func masqueradeQuery(conn *netlink.Conn, kind uint16, flags netlink.HeaderFlags, attrs ...netlink.Attribute) ([]netlink.Message, error) {
	message, err := masqueradeMessage(kind, flags, attrs...)
	if err != nil {
		return nil, err
	}
	return conn.Execute(message)
}

func masqueradeAttributes(message netlink.Message) (*netlink.AttributeDecoder, error) {
	if len(message.Data) < 4 {
		return nil, fmt.Errorf("short nftables response")
	}
	ad, err := netlink.NewAttributeDecoder(message.Data[4:])
	if err != nil {
		return nil, err
	}
	ad.ByteOrder = binary.BigEndian
	return ad, nil
}

func masqueradeGeneration(conn *netlink.Conn) (uint32, error) {
	messages, err := masqueradeQuery(conn, unix.NFT_MSG_GETGEN, netlink.Request)
	if err != nil {
		return 0, err
	}
	if len(messages) != 1 {
		return 0, fmt.Errorf("expected one nftables generation, got %d", len(messages))
	}
	ad, err := masqueradeAttributes(messages[0])
	if err != nil {
		return 0, err
	}
	var generation uint32
	for ad.Next() {
		if ad.Type() == unix.NFTA_GEN_ID {
			generation = ad.Uint32()
		}
	}
	if err := ad.Err(); err != nil {
		return 0, err
	}
	if generation == 0 {
		return 0, fmt.Errorf("kernel returned no usable nftables generation guard")
	}
	return generation, nil
}

func masqueradeBatch(generation uint32, messages []netlink.Message) error {
	var gen [4]byte
	binary.BigEndian.PutUint32(gen[:], generation)
	attrs, err := netlink.MarshalAttributes([]netlink.Attribute{{Type: unix.NFNL_BATCH_GENID, Data: gen[:]}})
	if err != nil {
		return err
	}
	begin := netlink.Message{
		Header: netlink.Header{Type: unix.NFNL_MSG_BATCH_BEGIN, Flags: netlink.Request | netlink.Acknowledge},
		Data:   append([]byte{0, unix.NFNETLINK_V0, 0, unix.NFNL_SUBSYS_NFTABLES}, attrs...),
	}
	end := netlink.Message{
		Header: netlink.Header{Type: unix.NFNL_MSG_BATCH_END, Flags: netlink.Request | netlink.Acknowledge},
		Data:   []byte{0, unix.NFNETLINK_V0, 0, unix.NFNL_SUBSYS_NFTABLES},
	}
	batch := make([]netlink.Message, 0, len(messages)+2)
	batch = append(batch, begin)
	batch = append(batch, messages...)
	batch = append(batch, end)
	conn, err := netlink.Dial(unix.NETLINK_NETFILTER, nil)
	if err != nil {
		return err
	}
	defer conn.Close()
	requests, err := conn.SendMessages(batch)
	if err != nil {
		return err
	}
	pending := make(map[uint32]struct{}, len(requests))
	for _, request := range requests {
		pending[request.Header.Sequence] = struct{}{}
	}
	for len(pending) > 0 {
		replies, err := conn.Receive()
		if err != nil {
			return fmt.Errorf("guarded nftables cleanup rejected (state may have changed): %w", err)
		}
		for _, reply := range replies {
			if reply.Header.Type == netlink.Error {
				delete(pending, reply.Header.Sequence)
			}
		}
	}
	return nil
}
