package vpn

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
)

func protocolPrefixForCluster(clusterID string) protocol.ID {
	return protocol.ID(fmt.Sprintf("/p2p-vpn/%s/kad/1.0.0", clusterID))
}

func StartCAAuthKicker(ctx context.Context, h host.Host, routingTable *RoutingTable, remotePeer peer.ID, caPubKey *mldsa87.PublicKey) {
	if caPubKey == nil {
		return // PKI not enforced, no kicker needed
	}
	routingTable.startWorker(func() {
		// Wait up to 5 seconds for the handshake to finish
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Second):
		}

		// If the peer is not registered in the routing table (handshake completed), disconnect it
		if !routingTable.HasPeer(remotePeer) {
			log.Printf("⚠️ Peer %s failed to authenticate via CA signature within 5 seconds. Disconnecting...", remotePeer)
			h.Network().ClosePeer(remotePeer)
		}
	})
}
