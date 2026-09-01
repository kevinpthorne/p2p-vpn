package vpn

import (
	"context"
	"log"
	"net"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
)

func NewRoutingTable() *RoutingTable {
	return &RoutingTable{
		ipToPeer:      make(map[string]peer.ID),
		PeerInfo:      make(map[peer.ID]*PeerRoutes),
		activeStreams: make(map[peer.ID]network.Stream),
		streamMutexes: make(map[peer.ID]*sync.Mutex),
		queues:        make(map[peer.ID]chan []byte),
	}
}

func (rt *RoutingTable) RegisterPeer(pid peer.ID, virtualIP string, subnets []string) (newSubnets []string, oldSubnets []string) {
	rt.Mu.Lock()
	defer rt.Mu.Unlock()

	// Strip CIDR mask for virtual IP mapping
	ip, _, err := net.ParseCIDR(virtualIP)
	if err == nil {
		rt.ipToPeer[ip.String()] = pid
	}

	oldInfo := rt.PeerInfo[pid]
	if oldInfo != nil {
		oldSubnets = oldInfo.Subnets
	}

	rt.PeerInfo[pid] = &PeerRoutes{
		VirtualIP: virtualIP,
		Subnets:   subnets,
	}

	return subnets, oldSubnets
}

func (rt *RoutingTable) UnregisterPeer(pid peer.ID) (virtualIP string, subnets []string) {
	rt.Mu.Lock()
	defer rt.Mu.Unlock()

	info := rt.PeerInfo[pid]
	if info != nil {
		virtualIP = info.VirtualIP
		subnets = info.Subnets
		ip, _, err := net.ParseCIDR(virtualIP)
		if err == nil {
			delete(rt.ipToPeer, ip.String())
		}
		delete(rt.PeerInfo, pid)
	}

	if s, ok := rt.activeStreams[pid]; ok {
		s.Close()
		delete(rt.activeStreams, pid)
	}
	delete(rt.streamMutexes, pid)

	// Clean up packet queue
	rt.CleanQueue(pid)

	return virtualIP, subnets
}

func (rt *RoutingTable) LookupPeer(destIP net.IP) (peer.ID, bool) {
	rt.Mu.RLock()
	defer rt.Mu.RUnlock()

	destStr := destIP.String()
	if pid, ok := rt.ipToPeer[destStr]; ok {
		return pid, true
	}

	// Subnet routing checks
	for pid, info := range rt.PeerInfo {
		for _, subnetStr := range info.Subnets {
			_, subnet, err := net.ParseCIDR(subnetStr)
			if err == nil && subnet.Contains(destIP) {
				return pid, true
			}
		}
	}

	return "", false
}

func (rt *RoutingTable) GetStream(pid peer.ID) (network.Stream, bool) {
	rt.Mu.RLock()
	defer rt.Mu.RUnlock()
	s, ok := rt.activeStreams[pid]
	return s, ok
}

func (rt *RoutingTable) SetStream(pid peer.ID, s network.Stream) {
	rt.Mu.Lock()
	defer rt.Mu.Unlock()
	rt.activeStreams[pid] = s
}

func (rt *RoutingTable) ClearStream(pid peer.ID) {
	rt.Mu.Lock()
	defer rt.Mu.Unlock()
	delete(rt.activeStreams, pid)
}

func (rt *RoutingTable) ClearStreamIfMatches(pid peer.ID, s network.Stream) {
	rt.Mu.Lock()
	defer rt.Mu.Unlock()
	if rt.activeStreams[pid] == s {
		delete(rt.activeStreams, pid)
	}
}

func (rt *RoutingTable) HasPeer(pid peer.ID) bool {
	rt.Mu.RLock()
	defer rt.Mu.RUnlock()
	_, ok := rt.PeerInfo[pid]
	return ok
}

func (rt *RoutingTable) GetOrCreateQueue(pid peer.ID, ctx context.Context, h host.Host, dataKey []byte, tunIfce TunInterface) chan []byte {
	rt.queuesMu.Lock()
	defer rt.queuesMu.Unlock()

	q, ok := rt.queues[pid]
	if !ok {
		q = make(chan []byte, 1024) // Buffer up to 1024 packets
		rt.queues[pid] = q
		go rt.peerWorkerLoop(ctx, pid, q, h, dataKey, tunIfce)
	}
	return q
}

func (rt *RoutingTable) CleanQueue(pid peer.ID) {
	rt.queuesMu.Lock()
	defer rt.queuesMu.Unlock()
	if q, ok := rt.queues[pid]; ok {
		close(q)
		delete(rt.queues, pid)
	}
}

func (rt *RoutingTable) peerWorkerLoop(ctx context.Context, pid peer.ID, q chan []byte, h host.Host, dataKey []byte, tunIfce TunInterface) {
	log.Printf("👤 Started packet worker loop for peer %s", pid)
	for {
		select {
		case <-ctx.Done():
			return
		case pkt, ok := <-q:
			if !ok {
				log.Printf("👤 Stopped packet worker loop for peer %s (queue closed)", pid)
				return
			}

			s, ok := rt.GetStream(pid)
			if !ok {
				// Open a new outbound stream
				transientCtx := network.WithAllowLimitedConn(ctx, "vpn-tunnel")
				var err error
				s, err = h.NewStream(transientCtx, pid, TunnelProtocol)
				if err != nil {
					log.Printf("⚠️ Failed to open outgoing stream to %s: %v", pid, err)
					// Drop packet and sleep briefly to avoid spinning
					time.Sleep(100 * time.Millisecond)
					continue
				}
				rt.SetStream(pid, s)

				// Start reader loop on this outbound stream
				go func(stream network.Stream) {
					defer stream.Close()
					defer rt.ClearStreamIfMatches(pid, stream)
					log.Printf("📥 Reader loop started on outbound tunnel stream to %s", pid)
					for {
						packet, err := ReadFrame(stream, dataKey)
						if err != nil {
							break
						}
						if _, err := tunIfce.Write(packet); err != nil {
							log.Printf("⚠️ Failed to inject packet to TUN interface: %v", err)
						}
					}
					log.Printf("❌ Reader loop stopped on outbound tunnel stream to %s", pid)
				}(s)
			}

			mu := rt.GetStreamMutex(pid)
			mu.Lock()
			err := writeFrame(s, pkt, dataKey)
			mu.Unlock()
			if err != nil {
				log.Printf("⚠️ Failed to write packet frame to peer %s: %v", pid, err)
				s.Reset()
				rt.ClearStreamIfMatches(pid, s)
			}
		}
	}
}

func (rt *RoutingTable) GetStreamMutex(pid peer.ID) *sync.Mutex {
	rt.Mu.Lock()
	defer rt.Mu.Unlock()
	m, ok := rt.streamMutexes[pid]
	if !ok {
		m = &sync.Mutex{}
		rt.streamMutexes[pid] = m
	}
	return m
}

type PeerRoutes struct {
	VirtualIP string
	Subnets   []string
}

type RoutingTable struct {
	Mu            sync.RWMutex
	PeerInfo      map[peer.ID]*PeerRoutes
	ipToPeer      map[string]peer.ID
	activeStreams map[peer.ID]network.Stream
	streamMutexes map[peer.ID]*sync.Mutex
	queues        map[peer.ID]chan []byte
	queuesMu      sync.RWMutex
}
