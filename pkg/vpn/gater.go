package vpn

import (
	"sync"

	"github.com/libp2p/go-libp2p/core/control"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/multiformats/go-multiaddr"
)

func NewWhitelistConnectionGater(allowed []peer.ID) *WhitelistConnectionGater {
	m := make(map[peer.ID]bool)
	for _, p := range allowed {
		m[p] = true
	}
	return &WhitelistConnectionGater{
		AllowedPeers: m,
	}
}

func (g *WhitelistConnectionGater) InterceptPeerDial(p peer.ID) bool {
	g.Mu.RLock()
	defer g.Mu.RUnlock()
	return g.AllowedPeers[p]
}

func (g *WhitelistConnectionGater) InterceptAddrDial(p peer.ID, addr multiaddr.Multiaddr) bool {
	g.Mu.RLock()
	defer g.Mu.RUnlock()
	return g.AllowedPeers[p]
}

func (g *WhitelistConnectionGater) InterceptAccept(c network.ConnMultiaddrs) bool {
	return true
}

func (g *WhitelistConnectionGater) InterceptSecured(dir network.Direction, p peer.ID, c network.ConnMultiaddrs) bool {
	g.Mu.RLock()
	defer g.Mu.RUnlock()
	return g.AllowedPeers[p]
}

func (g *WhitelistConnectionGater) InterceptUpgraded(c network.Conn) (bool, control.DisconnectReason) {
	return true, 0
}

type WhitelistConnectionGater struct {
	Mu           sync.RWMutex
	AllowedPeers map[peer.ID]bool
}
