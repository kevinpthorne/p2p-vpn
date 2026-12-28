package vpn

import (
	"context"
	"log"
	"strings"
	"time"

	"github.com/kevinpthorne/p2p-vpn/pkg/pki"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/multiformats/go-multiaddr"
)

const (
	resumeCheckInterval = 5 * time.Second
	resumeGap           = 30 * time.Second
)

// Compare actual wall-clock samples, not ticker timestamps or time.Sub (whose
// monotonic clock can exclude host sleep). This also covers a paused guest VM
// that never receives the host's logind sleep/resume notifications.
func watchClockGaps(ctx context.Context, ticks <-chan time.Time, now func() time.Time, recover func()) {
	previous := now()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticks:
			current := now()
			gap := time.Duration(current.UnixNano() - previous.UnixNano())
			if gap > resumeGap || gap < -resumeGap {
				recover()
				// A slow reconnect is not itself another suspension.
				current = now()
			}
			previous = current
		}
	}
}

func (d *Node) watchNetworkResume() {
	ticker := time.NewTicker(resumeCheckInterval)
	defer ticker.Stop()
	watchClockGaps(d.ctx, ticker.C, time.Now, d.recoverAfterResume)
}

func (d *Node) maintainBootstrapPeers() {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-d.ctx.Done():
			return
		case <-ticker.C:
			d.reconnectBootstrapPeers()
		}
	}
}

func (d *Node) recoverAfterResume() {
	if d.ctx.Err() != nil {
		return
	}
	log.Println("Detected a clock gap after suspension; rebuilding peer connections and routes")
	var peers []peer.AddrInfo
	for _, pid := range d.Host.Network().Peers() {
		peers = append(peers, d.Host.Peerstore().PeerInfo(pid))
		if err := d.RoutingTable.UnregisterPeer(pid, d.Tun); err != nil {
			log.Printf("Resume route cleanup for %s: %v", pid, err)
		}
		if err := d.Host.Network().ClosePeer(pid); err != nil {
			log.Printf("Resume connection cleanup for %s: %v", pid, err)
		}
	}
	// Restore relays before attempting the previous endpoint addresses, which
	// may include circuit paths. Normal DHT discovery continues in parallel.
	d.reconnectBootstrapPeers()
	for _, info := range peers {
		if d.ctx.Err() != nil {
			return
		}
		d.reconnectPeer(info)
	}
}

func (d *Node) reconnectBootstrapPeers() {
	for _, address := range d.Config.RelayAddrs {
		if d.ctx.Err() != nil {
			return
		}
		addr, err := multiaddr.NewMultiaddr(address)
		if err != nil {
			continue
		}
		info, err := peer.AddrInfoFromP2pAddr(addr)
		if err == nil {
			d.reconnectPeer(*info)
		}
	}
}

func (d *Node) reconnectPeer(info peer.AddrInfo) {
	if len(d.Host.Network().ConnsToPeer(info.ID)) != 0 {
		// A transport can remain healthy after its routing handshake timed
		// out. Retry the handshake rather than leaving a connected peer with
		// no usable route indefinitely.
		if !d.RoutingTable.HasPeer(info.ID) {
			var subnets []string
			for _, subnet := range strings.Split(d.Config.Advertise, ",") {
				if subnet = strings.TrimSpace(subnet); subnet != "" {
					subnets = append(subnets, subnet)
				}
			}
			PushHandshake(d.ctx, d.Host, info.ID, d.Config.Mode, d.Config.TunIP, subnets,
				d.RoutingTable, d.Tun, pki.CAPubKey, pki.NodeSignature, d.Config.DisableIPAuth)
		}
		return
	}
	ctx, cancel := context.WithTimeout(d.ctx, tunnelWriteTimeout)
	defer cancel()
	if err := d.Host.Connect(ctx, info); err != nil && d.ctx.Err() == nil {
		log.Printf("Reconnect to %s failed: %v", info.ID, err)
	}
}
