package vpn

import (
	"crypto/cipher"

	"github.com/libp2p/go-libp2p/core/connmgr"
)

// WhitelistConnectionGater filters incoming and outgoing connections based on a peer ID whitelist
var _ connmgr.ConnectionGater = (*WhitelistConnectionGater)(nil)

// Configuration Constants
const (
	TunnelProtocol    = "/p2p-vpn/tunnel/1.0.0"
	HandshakeProtocol = "/p2p-vpn/handshake/1.0.0"
)

// HelloMessage is exchanged first to identify node roles before sending routing data

// HandshakeMessage contains the routes and virtual IP details of an endpoint

// PeerRoutes holds routing information for a remote peer

// RoutingTable manages mappings from IP/Subnets to Peer IDs and streams

// Cryptography Caching & Fast Nonces
var (
	dataAEAD  cipher.AEAD
	nonceSalt uint32
	nonceSeq  uint64
)

// Framing Helpers

// Handshake execution
