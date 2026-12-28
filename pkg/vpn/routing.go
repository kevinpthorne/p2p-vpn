package vpn

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
)

func NewRoutingTable() *RoutingTable {
	return &RoutingTable{
		ipToPeer:      make(map[netip.Addr]peer.ID),
		PeerInfo:      make(map[peer.ID]*PeerRoutes),
		activeStreams: make(map[peer.ID]network.Stream),
		streamMutexes: make(map[peer.ID]*sync.Mutex),
		queues:        make(map[peer.ID]chan []byte),
		queueCancels:  make(map[peer.ID]context.CancelFunc),
		ignored:       make(map[netip.Prefix]struct{}),
		installed:     make(map[netip.Prefix]struct{}),
	}
}

// SetRouteFilter initializes policy before any peers have been registered.
// Live changes must use ApplyRouteFilter so native routes are reconciled.
func (rt *RoutingTable) SetRouteFilter(ignoredSubnets []string, acceptExitNode bool) error {
	ignored, err := parseIgnoredSubnets(ignoredSubnets)
	if err != nil {
		return err
	}
	rt.reconcileMu.Lock()
	defer rt.reconcileMu.Unlock()
	rt.Mu.Lock()
	defer rt.Mu.Unlock()
	if rt.routesClosed {
		return io.ErrClosedPipe
	}
	if len(rt.PeerInfo) != 0 || len(rt.installed) != 0 {
		return errors.New("route filter initialization requires an empty routing table")
	}
	rt.ignored = ignored
	rt.acceptExitNode = acceptExitNode
	return nil
}

func parseIPv4Prefix(cidr string) (netip.Prefix, error) {
	prefix, err := netip.ParsePrefix(strings.TrimSpace(cidr))
	if err != nil {
		return netip.Prefix{}, err
	}
	if !prefix.Addr().Is4() {
		return netip.Prefix{}, fmt.Errorf("not an IPv4 prefix: %s", cidr)
	}
	return prefix.Masked(), nil
}

func parseIgnoredSubnets(subnets []string) (map[netip.Prefix]struct{}, error) {
	ignored := make(map[netip.Prefix]struct{}, len(subnets))
	for _, cidr := range subnets {
		prefix, err := parseIPv4Prefix(cidr)
		if err != nil {
			return nil, fmt.Errorf("invalid ignored subnet %q: %w", cidr, err)
		}
		ignored[prefix] = struct{}{}
	}
	return ignored, nil
}

func (rt *RoutingTable) ShouldAcceptSubnet(cidr string) bool {
	prefix, err := parseIPv4Prefix(cidr)
	if err != nil {
		return false
	}
	rt.Mu.RLock()
	defer rt.Mu.RUnlock()
	return rt.shouldAcceptPrefixLocked(prefix)
}

func (rt *RoutingTable) shouldAcceptPrefixLocked(prefix netip.Prefix) bool {
	if rt.routesClosed || (prefix.Bits() == 0 && !rt.acceptExitNode) {
		return false
	}
	_, ignored := rt.ignored[prefix]
	return !ignored
}

// SetOnRoutesChanged installs a notification called without either routing lock.
func (rt *RoutingTable) SetOnRoutesChanged(callback func()) {
	rt.Mu.Lock()
	rt.onRoutesChanged = callback
	rt.Mu.Unlock()
}

// SetExitValidator installs the physical-underlay check used before /0 activation.
// The validator may read routing state, but must not mutate route policy.
func (rt *RoutingTable) SetExitValidator(validate func() error) {
	rt.reconcileMu.Lock()
	defer rt.reconcileMu.Unlock()
	rt.Mu.Lock()
	rt.validateExit = validate
	rt.exitValidated = false
	rt.refreshAcceptedLocked()
	rt.Mu.Unlock()
}

func (rt *RoutingTable) notifyRoutesChanged() {
	rt.Mu.RLock()
	callback := rt.onRoutesChanged
	rt.Mu.RUnlock()
	if callback != nil {
		callback()
	}
}

func virtualIPv4(virtualIP string) (netip.Addr, bool) {
	if prefix, err := netip.ParsePrefix(virtualIP); err == nil && prefix.Addr().Is4() {
		return prefix.Addr(), true
	}
	ip, err := netip.ParseAddr(virtualIP)
	return ip, err == nil && ip.Is4()
}

func (rt *RoutingTable) RegisterPeer(pid peer.ID, virtualIP string, subnets []string, tun TunInterface) error {
	rt.reconcileMu.Lock()
	rt.Mu.RLock()
	if rt.routesClosed {
		rt.Mu.RUnlock()
		rt.reconcileMu.Unlock()
		return io.ErrClosedPipe
	}
	previous := rt.PeerInfo[pid]
	unchanged := previous != nil && previous.VirtualIP == virtualIP && slices.Equal(previous.Subnets, subnets)
	rt.Mu.RUnlock()
	if unchanged {
		changed, err := rt.reconcileRoutes(tun)
		rt.reconcileMu.Unlock()
		if changed {
			rt.notifyRoutesChanged()
		}
		return err
	}
	info := &PeerRoutes{
		VirtualIP:       virtualIP,
		Subnets:         append([]string(nil), subnets...),
		AcceptedSubnets: make([]string, 0),
		peerKey:         pid.String(),
	}
	seen := make(map[netip.Prefix]struct{}, len(subnets))
	for _, cidr := range subnets {
		prefix, err := parseIPv4Prefix(cidr)
		if err != nil {
			continue
		}
		if _, exists := seen[prefix]; !exists {
			seen[prefix] = struct{}{}
			info.prefixes = append(info.prefixes, prefix)
		}
	}

	rt.Mu.Lock()
	if previous := rt.PeerInfo[pid]; previous != nil {
		if ip, ok := virtualIPv4(previous.VirtualIP); ok && rt.ipToPeer[ip] == pid {
			delete(rt.ipToPeer, ip)
		}
	}
	rt.PeerInfo[pid] = info
	if ip, ok := virtualIPv4(virtualIP); ok {
		rt.ipToPeer[ip] = pid
	}
	rt.Mu.Unlock()
	_, err := rt.reconcileRoutes(tun)
	rt.reconcileMu.Unlock()
	rt.notifyRoutesChanged()
	return err
}

func (rt *RoutingTable) UnregisterPeer(pid peer.ID, tun TunInterface) error {
	rt.reconcileMu.Lock()
	rt.Mu.Lock()
	if info := rt.PeerInfo[pid]; info != nil {
		if ip, ok := virtualIPv4(info.VirtualIP); ok && rt.ipToPeer[ip] == pid {
			delete(rt.ipToPeer, ip)
		}
		delete(rt.PeerInfo, pid)
	}
	stream := rt.activeStreams[pid]
	delete(rt.activeStreams, pid)
	delete(rt.streamMutexes, pid)
	rt.Mu.Unlock()
	_, err := rt.reconcileRoutes(tun)
	rt.reconcileMu.Unlock()
	// Closing a stream can invoke network callbacks, so neither lock is held.
	if stream != nil {
		err = errors.Join(err, stream.Reset())
	}
	rt.CleanQueue(pid)
	rt.notifyRoutesChanged()
	return err
}

// ApplyRouteFilter restores the previous policy if any adapter operation fails.
// Successful native operations, including rollback failures, remain tracked so
// a later mutation or CloseRoutes can reconcile the actual installed state.
func (rt *RoutingTable) ApplyRouteFilter(ignoredSubnets []string, acceptExitNode bool, tun TunInterface) error {
	ignored, err := parseIgnoredSubnets(ignoredSubnets)
	if err != nil {
		return err
	}
	rt.reconcileMu.Lock()
	rt.Mu.Lock()
	if rt.routesClosed {
		rt.Mu.Unlock()
		rt.reconcileMu.Unlock()
		return io.ErrClosedPipe
	}
	previousIgnored, previousExit := rt.ignored, rt.acceptExitNode
	rt.ignored, rt.acceptExitNode = ignored, acceptExitNode
	rt.refreshAcceptedLocked()
	rt.Mu.Unlock()
	_, err = rt.reconcileRoutes(tun)
	if err != nil {
		rt.Mu.Lock()
		rt.ignored, rt.acceptExitNode = previousIgnored, previousExit
		rt.refreshAcceptedLocked()
		rt.Mu.Unlock()
		if _, rollbackErr := rt.reconcileRoutes(tun); rollbackErr != nil {
			err = errors.Join(err, fmt.Errorf("restoring previous route filter: %w", rollbackErr))
		}
	}
	rt.reconcileMu.Unlock()
	rt.notifyRoutesChanged()
	return err
}

// refreshAcceptedLocked publishes only routes both eligible and installed.
func (rt *RoutingTable) refreshAcceptedLocked() {
	for _, info := range rt.PeerInfo {
		info.AcceptedSubnets = info.AcceptedSubnets[:0]
		info.acceptedPrefixes = info.acceptedPrefixes[:0]
		for _, prefix := range info.prefixes {
			if prefix.Bits() == 0 && rt.validateExit != nil && !rt.exitValidated {
				continue
			}
			if _, installed := rt.installed[prefix]; installed && rt.shouldAcceptPrefixLocked(prefix) {
				info.AcceptedSubnets = append(info.AcceptedSubnets, prefix.String())
				info.acceptedPrefixes = append(info.acceptedPrefixes, prefix)
			}
		}
	}
}

// reconcileRoutes requires reconcileMu, but never holds Mu across native calls.
func (rt *RoutingTable) reconcileRoutes(tun TunInterface) (changed bool, result error) {
	rt.Mu.Lock()
	desired := make(map[netip.Prefix]int)
	for _, info := range rt.PeerInfo {
		for _, prefix := range info.prefixes {
			if rt.shouldAcceptPrefixLocked(prefix) {
				desired[prefix]++
			}
		}
	}
	defaultPrefix := netip.PrefixFrom(netip.IPv4Unspecified(), 0)
	_, defaultInstalled := rt.installed[defaultPrefix]
	if desired[defaultPrefix] == 0 {
		rt.exitValidated = false
	}
	needsExitValidation := desired[defaultPrefix] > 0 && rt.validateExit != nil && (!defaultInstalled || !rt.exitValidated)
	rt.refreshAcceptedLocked()
	var additions, deletions []netip.Prefix
	for prefix := range rt.installed {
		if desired[prefix] == 0 {
			deletions = append(deletions, prefix)
		}
	}
	for prefix := range desired {
		if _, installed := rt.installed[prefix]; !installed {
			additions = append(additions, prefix)
		}
	}
	validateExit := rt.validateExit
	rt.Mu.Unlock()
	sortPrefixes := func(prefixes []netip.Prefix) {
		sort.Slice(prefixes, func(i, j int) bool {
			if compared := prefixes[i].Addr().Compare(prefixes[j].Addr()); compared != 0 {
				return compared < 0
			}
			return prefixes[i].Bits() < prefixes[j].Bits()
		})
	}
	sortPrefixes(deletions)
	sortPrefixes(additions)
	for _, prefix := range deletions {
		var err error
		if tun == nil {
			err = errors.New("no TUN adapter")
		} else {
			err = tun.DeleteRoute(prefix.String())
		}
		if err != nil {
			result = errors.Join(result, fmt.Errorf("delete route %s: %w", prefix, err))
			continue
		}
		changed = true
		rt.Mu.Lock()
		delete(rt.installed, prefix)
		rt.refreshAcceptedLocked()
		rt.Mu.Unlock()
	}
	var exitErr error
	if needsExitValidation {
		exitErr = validateExit()
		if exitErr != nil {
			result = errors.Join(result, fmt.Errorf("activate exit route: %w", exitErr))
		} else {
			rt.Mu.Lock()
			rt.exitValidated = true
			rt.refreshAcceptedLocked()
			rt.Mu.Unlock()
			changed = changed || defaultInstalled
		}
	}
	for _, prefix := range additions {
		if prefix.Bits() == 0 && exitErr != nil {
			continue
		}
		var err error
		if tun == nil {
			err = errors.New("no TUN adapter")
		} else {
			err = tun.AddRoute(prefix.String())
		}
		if err != nil {
			result = errors.Join(result, fmt.Errorf("add route %s: %w", prefix, err))
			continue
		}
		changed = true
		rt.Mu.Lock()
		rt.installed[prefix] = struct{}{}
		rt.refreshAcceptedLocked()
		rt.Mu.Unlock()
	}
	return changed, result
}

// CloseRoutes stops forwarding and removes only successfully installed routes.
// It must run before the TUN is closed; repeated calls retry failed deletions.
func (rt *RoutingTable) CloseRoutes(tun TunInterface) error {
	rt.reconcileMu.Lock()
	rt.Mu.Lock()
	rt.routesClosed = true
	clear(rt.ipToPeer)
	rt.refreshAcceptedLocked()
	rt.Mu.Unlock()
	_, err := rt.reconcileRoutes(tun)
	rt.reconcileMu.Unlock()
	rt.notifyRoutesChanged()
	return err
}

func (rt *RoutingTable) LookupPeer(destIP net.IP) (peer.ID, bool) {
	ip, ok := netip.AddrFromSlice(destIP)
	if !ok {
		return "", false
	}
	ip = ip.Unmap()
	if !ip.Is4() {
		return "", false
	}
	rt.Mu.RLock()
	defer rt.Mu.RUnlock()
	if pid, exists := rt.ipToPeer[ip]; exists {
		return pid, true
	}
	var best peer.ID
	bestBits := -1
	bestKey := ""
	for pid, info := range rt.PeerInfo {
		for _, prefix := range info.acceptedPrefixes {
			if prefix.Contains(ip) && (prefix.Bits() > bestBits || (prefix.Bits() == bestBits && info.peerKey < bestKey)) {
				best, bestBits, bestKey = pid, prefix.Bits(), info.peerKey
			}
		}
	}
	return best, bestBits >= 0
}

func (rt *RoutingTable) GetStream(pid peer.ID) (network.Stream, bool) {
	rt.Mu.RLock()
	defer rt.Mu.RUnlock()
	s, ok := rt.activeStreams[pid]
	return s, ok
}

func (rt *RoutingTable) SetStream(pid peer.ID, s network.Stream) bool {
	rt.Mu.Lock()
	if rt.streamsClosed {
		rt.Mu.Unlock()
		_ = s.Reset()
		return false
	}
	rt.activeStreams[pid] = s
	rt.Mu.Unlock()
	return true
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

func (rt *RoutingTable) GetOrCreateQueue(pid peer.ID, ctx context.Context, h host.Host, dataKey []byte, tun TunInterface, txBytes *uint64, rxBytes *uint64) chan []byte {
	rt.queuesMu.Lock()
	defer rt.queuesMu.Unlock()
	if rt.closed {
		return nil
	}

	q, ok := rt.queues[pid]
	if !ok {
		q = make(chan []byte, 1024)
		workerCtx, cancel := context.WithCancel(ctx)
		rt.queues[pid] = q
		rt.queueCancels[pid] = cancel
		rt.workers.Add(1)
		go func() {
			defer rt.workers.Done()
			rt.peerWorkerLoop(workerCtx, pid, q, h, dataKey, tun, txBytes, rxBytes)
		}()
	}
	return q
}

func (rt *RoutingTable) CleanQueue(pid peer.ID) {
	rt.queuesMu.Lock()
	defer rt.queuesMu.Unlock()
	if cancel, ok := rt.queueCancels[pid]; ok {
		cancel()
		delete(rt.queueCancels, pid)
		delete(rt.queues, pid)
	}
}

func (rt *RoutingTable) peerWorkerLoop(ctx context.Context, pid peer.ID, q chan []byte, h host.Host, dataKey []byte, tunIfce TunInterface, txBytes *uint64, rxBytes *uint64) {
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
				openCtx, cancel := context.WithTimeout(ctx, tunnelWriteTimeout)
				transientCtx := network.WithAllowLimitedConn(openCtx, "vpn-tunnel")
				var err error
				s, err = h.NewStream(transientCtx, pid, TunnelProtocol)
				cancel()
				if err != nil {
					log.Printf("⚠️ Failed to open outgoing stream to %s: %v", pid, err)
					// Drop packet and sleep briefly to avoid spinning
					time.Sleep(100 * time.Millisecond)
					continue
				}
				if !rt.SetStream(pid, s) {
					return
				}

				// Start reader loop on this outbound stream
				stream := s
				rt.startWorker(func() {
					release := cancelStreamOnDone(ctx, stream)
					defer release()
					defer stream.Close()
					defer rt.ClearStreamIfMatches(pid, stream)
					log.Printf("📥 Reader loop started on outbound tunnel stream to %s", pid)
					for {
						packet, err := ReadFrame(stream, dataKey, rxBytes)
						if err != nil {
							break
						}
						if _, err := tunIfce.Write(packet); err != nil {
							log.Printf("⚠️ Failed to inject packet to TUN interface: %v", err)
						}
					}
					log.Printf("❌ Reader loop stopped on outbound tunnel stream to %s", pid)
				})
			}

			mu := rt.GetStreamMutex(pid)
			mu.Lock()
			err := writeTunnelFrame(s, pkt, dataKey, txBytes)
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
	VirtualIP       string
	Subnets         []string
	AcceptedSubnets []string

	peerKey          string
	prefixes         []netip.Prefix
	acceptedPrefixes []netip.Prefix
}

type RoutingTable struct {
	Mu            sync.RWMutex
	PeerInfo      map[peer.ID]*PeerRoutes
	ipToPeer      map[netip.Addr]peer.ID
	activeStreams map[peer.ID]network.Stream
	streamsClosed bool
	streamMutexes map[peer.ID]*sync.Mutex
	queues        map[peer.ID]chan []byte
	queuesMu      sync.RWMutex
	queueCancels  map[peer.ID]context.CancelFunc
	closed        bool
	workers       sync.WaitGroup

	reconcileMu     sync.Mutex
	ignored         map[netip.Prefix]struct{}
	acceptExitNode  bool
	installed       map[netip.Prefix]struct{}
	routesClosed    bool
	onRoutesChanged func()
	validateExit    func() error
	exitValidated   bool
}

func (rt *RoutingTable) startWorker(fn func()) {
	rt.queuesMu.Lock()
	if rt.closed {
		rt.queuesMu.Unlock()
		return
	}
	rt.workers.Add(1)
	rt.queuesMu.Unlock()
	go func() {
		defer rt.workers.Done()
		fn()
	}()
}

func (rt *RoutingTable) Close() error {
	rt.queuesMu.Lock()
	rt.closed = true
	for pid, cancel := range rt.queueCancels {
		cancel()
		delete(rt.queueCancels, pid)
		delete(rt.queues, pid)
	}
	rt.queuesMu.Unlock()
	rt.Mu.Lock()
	rt.streamsClosed = true
	streams := rt.activeStreams
	rt.activeStreams = make(map[peer.ID]network.Stream)
	rt.Mu.Unlock()
	var err error
	for _, s := range streams {
		err = errors.Join(err, s.Reset())
	}
	return err
}

func (rt *RoutingTable) Wait() { rt.workers.Wait() }
