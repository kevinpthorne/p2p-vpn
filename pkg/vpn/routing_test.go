package vpn

import (
	"errors"
	"io"
	"net"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
)

type policyRouteCall struct {
	operation string
	cidr      string
}

type policyRouteRecorder struct {
	mu        sync.Mutex
	calls     []policyRouteCall
	installed map[string]bool
	failure   func(operation, cidr string) error
	observe   func(operation, cidr string)
}

func newPolicyRouteTun(t *testing.T) (*ChannelTun, *policyRouteRecorder) {
	t.Helper()
	recorder := &policyRouteRecorder{installed: make(map[string]bool)}
	tun := NewChannelTun("route-policy-test", recorder)
	t.Cleanup(func() { _ = tun.Close() })
	return tun, recorder
}

func (r *policyRouteRecorder) OnConfigure(string) error { return nil }
func (r *policyRouteRecorder) OnAddRoute(cidr string) error {
	return r.change("add", cidr)
}
func (r *policyRouteRecorder) OnDeleteRoute(cidr string) error {
	return r.change("delete", cidr)
}
func (r *policyRouteRecorder) change(operation, cidr string) error {
	r.mu.Lock()
	r.calls = append(r.calls, policyRouteCall{operation, cidr})
	r.mu.Unlock()
	if r.observe != nil {
		r.observe(operation, cidr)
	}
	if r.failure != nil {
		if err := r.failure(operation, cidr); err != nil {
			return err
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if operation == "add" {
		r.installed[cidr] = true
	} else {
		delete(r.installed, cidr)
	}
	return nil
}
func (r *policyRouteRecorder) count(operation, cidr string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	count := 0
	for _, call := range r.calls {
		if call.operation == operation && call.cidr == cidr {
			count++
		}
	}
	return count
}
func (r *policyRouteRecorder) has(cidr string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.installed[cidr]
}

func policyPeerSnapshot(rt *RoutingTable, pid peer.ID) (advertised, accepted []string) {
	rt.Mu.RLock()
	defer rt.Mu.RUnlock()
	if info := rt.PeerInfo[pid]; info != nil {
		return append([]string{}, info.Subnets...), append([]string{}, info.AcceptedSubnets...)
	}
	return nil, nil
}

func requirePolicyLookup(t *testing.T, rt *RoutingTable, address string, want peer.ID) {
	t.Helper()
	got, ok := rt.LookupPeer(net.ParseIP(address))
	if ok != (want != "") || got != want {
		t.Fatalf("LookupPeer(%s) = (%s, %t), want (%s, %t)", address, got, ok, want, want != "")
	}
}

func TestRouteFilterCanonicalAdvertisements(t *testing.T) {
	rt := NewRoutingTable()
	tun, routes := newPolicyRouteTun(t)
	if err := rt.SetRouteFilter([]string{"10.101.42.9/16", "10.100.0.0/16"}, false); err != nil {
		t.Fatal(err)
	}
	for _, cidr := range []string{"not-cidr", "::/0"} {
		if err := rt.SetRouteFilter([]string{cidr}, true); err == nil {
			t.Fatalf("accepted invalid ignored subnet %q", cidr)
		}
	}
	if rt.ShouldAcceptSubnet("10.101.0.0/16") || rt.ShouldAcceptSubnet("0.0.0.7/0") || rt.ShouldAcceptSubnet("::/0") || rt.ShouldAcceptSubnet("invalid") {
		t.Fatal("invalid, IPv6, ignored, or default route passed the filter")
	}
	if !rt.ShouldAcceptSubnet("10.100.1.77/24") {
		t.Fatal("ignore matching used containment instead of exact canonical CIDR")
	}
	advertised := []string{"10.100.1.77/24", "10.100.1.0/24", "0.0.0.7/0", "::/0", "not-cidr", "10.101.9.1/16"}
	original := append([]string(nil), advertised...)
	pid := peer.ID("canonical-gateway")
	if err := rt.RegisterPeer(pid, "10.200.0.1/24", advertised, tun); err != nil {
		t.Fatal(err)
	}
	advertised[0] = "192.0.2.0/24"
	gotAds, gotAccepted := policyPeerSnapshot(rt, pid)
	if !reflect.DeepEqual(gotAds, original) || !reflect.DeepEqual(gotAccepted, []string{"10.100.1.0/24"}) {
		t.Fatalf("advertised = %v, accepted = %v", gotAds, gotAccepted)
	}
	if routes.count("add", "10.100.1.0/24") != 1 || routes.count("add", "0.0.0.0/0") != 0 {
		t.Fatal("canonical duplicate or rejected default reached the adapter")
	}
	requirePolicyLookup(t, rt, "10.100.1.25", pid)
	requirePolicyLookup(t, rt, "10.101.1.25", "")
	requirePolicyLookup(t, rt, "8.8.8.8", "")
	requirePolicyLookup(t, rt, "10.200.0.1", pid)
	if err := rt.ApplyRouteFilter([]string{"10.100.1.99/24"}, true, tun); err != nil {
		t.Fatal(err)
	}
	_, gotAccepted = policyPeerSnapshot(rt, pid)
	if !reflect.DeepEqual(gotAccepted, []string{"0.0.0.0/0", "10.101.0.0/16"}) {
		t.Fatalf("accepted after policy change = %v", gotAccepted)
	}
	if routes.count("delete", "10.100.1.0/24") != 1 || routes.count("add", "0.0.0.0/0") != 1 {
		t.Fatal("policy did not reconcile canonical routes")
	}
	requirePolicyLookup(t, rt, "8.8.8.8", pid)
	requirePolicyLookup(t, rt, "10.200.0.1", pid)
	if err := rt.CloseRoutes(tun); err != nil {
		t.Fatal(err)
	}
	requirePolicyLookup(t, rt, "10.200.0.1", "")
	requirePolicyLookup(t, rt, "8.8.8.8", "")
	if err := rt.RegisterPeer(pid, "10.200.0.1/24", original, tun); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("late registration = %v, want closed pipe", err)
	}
}

func TestRouteUnionLongestPrefixAndVIPOwnership(t *testing.T) {
	rt := NewRoutingTable()
	tun, routes := newPolicyRouteTun(t)
	notifications := 0
	rt.SetOnRoutesChanged(func() { notifications++ })
	broad := peer.ID("broad-gateway")
	low, high := peer.ID("specific-a"), peer.ID("specific-b")
	if low.String() > high.String() {
		low, high = high, low
	}
	if err := rt.RegisterPeer(broad, "10.100.1.25/24", []string{"10.100.0.0/16"}, tun); err != nil {
		t.Fatal(err)
	}
	for _, pid := range []peer.ID{high, low, low} {
		if err := rt.RegisterPeer(pid, "", []string{"10.100.1.77/24", "10.100.1.0/24"}, tun); err != nil {
			t.Fatal(err)
		}
	}
	if notifications != 3 {
		t.Fatalf("identical handshake notified a route change: %d notifications", notifications)
	}
	if routes.count("add", "10.100.1.0/24") != 1 {
		t.Fatal("shared and repeated advertisements added the same route more than once")
	}
	requirePolicyLookup(t, rt, "10.100.1.26", low)
	requirePolicyLookup(t, rt, "10.100.2.26", broad)
	requirePolicyLookup(t, rt, "10.100.1.25", broad)
	if err := rt.UnregisterPeer(low, tun); err != nil {
		t.Fatal(err)
	}
	if routes.count("delete", "10.100.1.0/24") != 0 {
		t.Fatal("first shared owner deleted a live route")
	}
	requirePolicyLookup(t, rt, "10.100.1.26", high)
	if err := rt.UnregisterPeer(high, tun); err != nil {
		t.Fatal(err)
	}
	if routes.count("delete", "10.100.1.0/24") != 1 {
		t.Fatal("last shared owner did not delete its route")
	}
	requirePolicyLookup(t, rt, "10.100.1.26", broad)
	if err := rt.RegisterPeer(low, "10.100.1.25/24", nil, tun); err != nil {
		t.Fatal(err)
	}
	if err := rt.UnregisterPeer(broad, tun); err != nil {
		t.Fatal(err)
	}
	requirePolicyLookup(t, rt, "10.100.1.25", low)
	if err := rt.RegisterPeer(low, "10.200.0.2/24", nil, tun); err != nil {
		t.Fatal(err)
	}
	requirePolicyLookup(t, rt, "10.100.1.25", "")
	requirePolicyLookup(t, rt, "10.200.0.2", low)
}

func TestRouteUnionSharedDefault(t *testing.T) {
	rt := NewRoutingTable()
	tun, routes := newPolicyRouteTun(t)
	if err := rt.SetRouteFilter(nil, true); err != nil {
		t.Fatal(err)
	}
	first, second := peer.ID("exit-one"), peer.ID("exit-two")
	for _, pid := range []peer.ID{first, second} {
		if err := rt.RegisterPeer(pid, "", []string{"192.0.2.12/0", "0.0.0.0/0"}, tun); err != nil {
			t.Fatal(err)
		}
	}
	if routes.count("add", "0.0.0.0/0") != 1 {
		t.Fatal("shared exit route was not installed exactly once")
	}
	if err := rt.UnregisterPeer(first, tun); err != nil {
		t.Fatal(err)
	}
	requirePolicyLookup(t, rt, "1.1.1.1", second)
	if routes.count("delete", "0.0.0.0/0") != 0 {
		t.Fatal("shared default deleted before its last owner left")
	}
	if err := rt.UnregisterPeer(second, tun); err != nil {
		t.Fatal(err)
	}
	if routes.count("delete", "0.0.0.0/0") != 1 {
		t.Fatal("last default owner did not delete route")
	}
	requirePolicyLookup(t, rt, "1.1.1.1", "")
}

func TestRouteFailedAddAndDeleteForwarding(t *testing.T) {
	rt := NewRoutingTable()
	tun, routes := newPolicyRouteTun(t)
	pid := peer.ID("failure-gateway")
	addFailure := errors.New("route add rejected")
	deleteFailure := errors.New("route delete rejected")
	failAdd, failDelete := true, false
	routes.failure = func(operation, cidr string) error {
		if operation == "add" && cidr == "10.102.0.0/24" && failAdd {
			return addFailure
		}
		if operation == "delete" && cidr == "10.101.0.0/24" && failDelete {
			return deleteFailure
		}
		return nil
	}
	advertised := []string{"10.101.0.0/24", "10.102.0.0/24"}
	if err := rt.RegisterPeer(pid, "10.200.0.1/24", advertised, tun); !errors.Is(err, addFailure) {
		t.Fatalf("registration failure = %v", err)
	}
	_, accepted := policyPeerSnapshot(rt, pid)
	if !reflect.DeepEqual(accepted, []string{"10.101.0.0/24"}) {
		t.Fatalf("accepted after partial add = %v", accepted)
	}
	requirePolicyLookup(t, rt, "10.101.0.20", pid)
	requirePolicyLookup(t, rt, "10.102.0.20", "")
	failAdd = false
	if err := rt.RegisterPeer(pid, "10.200.0.1/24", advertised, tun); err != nil {
		t.Fatal(err)
	}
	if routes.count("add", "10.101.0.0/24") != 1 || routes.count("add", "10.102.0.0/24") != 2 {
		t.Fatal("retry reinstalled a successful route or failed to retry the unsuccessful add")
	}
	failDelete = true
	if err := rt.UnregisterPeer(pid, tun); !errors.Is(err, deleteFailure) {
		t.Fatalf("unregistration failure = %v", err)
	}
	requirePolicyLookup(t, rt, "10.101.0.20", "")
	requirePolicyLookup(t, rt, "10.200.0.1", "")
	if !routes.has("10.101.0.0/24") || routes.has("10.102.0.0/24") {
		t.Fatal("partial delete fixture does not reflect actual installed routes")
	}
	if err := rt.CloseRoutes(tun); !errors.Is(err, deleteFailure) {
		t.Fatalf("cleanup did not retain failed route ownership: %v", err)
	}
	failDelete = false
	if err := rt.CloseRoutes(tun); err != nil {
		t.Fatal(err)
	}
	if routes.has("10.101.0.0/24") || routes.count("delete", "10.101.0.0/24") != 3 {
		t.Fatal("cleanup did not retry the retained installed route")
	}
}

func TestRouteFilterRollback(t *testing.T) {
	t.Run("failed exit add restores removed subnet", func(t *testing.T) {
		rt := NewRoutingTable()
		tun, routes := newPolicyRouteTun(t)
		pid := peer.ID("rollback-gateway")
		if err := rt.RegisterPeer(pid, "10.200.0.1/24", []string{"10.100.1.0/24", "0.0.0.0/0"}, tun); err != nil {
			t.Fatal(err)
		}
		failure := errors.New("exit add failed")
		routes.failure = func(operation, cidr string) error {
			if operation == "add" && cidr == "0.0.0.0/0" {
				return failure
			}
			return nil
		}
		if err := rt.ApplyRouteFilter([]string{"10.100.1.22/24"}, true, tun); !errors.Is(err, failure) {
			t.Fatalf("policy failure = %v", err)
		}
		if !rt.ShouldAcceptSubnet("10.100.1.0/24") || rt.ShouldAcceptSubnet("0.0.0.0/0") {
			t.Fatal("failed policy did not restore prior filter")
		}
		requirePolicyLookup(t, rt, "10.100.1.25", pid)
		requirePolicyLookup(t, rt, "8.8.8.8", "")
		if routes.count("add", "10.100.1.0/24") != 2 || routes.count("delete", "10.100.1.0/24") != 1 {
			t.Fatal("rollback did not restore the actual adapter route")
		}
	})
	t.Run("failed delete restores forwarding", func(t *testing.T) {
		rt := NewRoutingTable()
		tun, routes := newPolicyRouteTun(t)
		pid := peer.ID("delete-rollback-gateway")
		if err := rt.RegisterPeer(pid, "", []string{"10.100.1.0/24"}, tun); err != nil {
			t.Fatal(err)
		}
		failure := errors.New("delete failed")
		routes.failure = func(operation, cidr string) error {
			if operation == "delete" {
				return failure
			}
			return nil
		}
		if err := rt.ApplyRouteFilter([]string{"10.100.1.0/24"}, false, tun); !errors.Is(err, failure) {
			t.Fatalf("policy failure = %v", err)
		}
		requirePolicyLookup(t, rt, "10.100.1.25", pid)
		if routes.count("add", "10.100.1.0/24") != 1 {
			t.Fatal("rollback redundantly added a route whose deletion failed")
		}
	})
	t.Run("rollback errors retain cleanup ownership without forwarding", func(t *testing.T) {
		rt := NewRoutingTable()
		tun, routes := newPolicyRouteTun(t)
		pid := peer.ID("double-failure-gateway")
		if err := rt.SetRouteFilter([]string{"10.102.0.0/24"}, false); err != nil {
			t.Fatal(err)
		}
		if err := rt.RegisterPeer(pid, "", []string{"10.101.0.0/24", "0.0.0.0/0", "10.102.0.0/24"}, tun); err != nil {
			t.Fatal(err)
		}
		primary := errors.New("new route rejected")
		rollbackDelete := errors.New("rollback default delete failed")
		rollbackAdd := errors.New("rollback subnet add failed")
		routes.failure = func(operation, cidr string) error {
			switch {
			case operation == "add" && cidr == "10.102.0.0/24":
				return primary
			case operation == "delete" && cidr == "0.0.0.0/0":
				return rollbackDelete
			case operation == "add" && cidr == "10.101.0.0/24":
				return rollbackAdd
			}
			return nil
		}
		err := rt.ApplyRouteFilter([]string{"10.101.0.0/24"}, true, tun)
		if !errors.Is(err, primary) || !errors.Is(err, rollbackDelete) || !errors.Is(err, rollbackAdd) {
			t.Fatalf("missing original or rollback errors: %v", err)
		}
		if !rt.ShouldAcceptSubnet("10.101.0.0/24") || rt.ShouldAcceptSubnet("0.0.0.0/0") || rt.ShouldAcceptSubnet("10.102.0.0/24") {
			t.Fatal("prior filter was not restored after rollback failure")
		}
		_, accepted := policyPeerSnapshot(rt, pid)
		if len(accepted) != 0 {
			t.Fatalf("failed rollback reported working routes: %v", accepted)
		}
		requirePolicyLookup(t, rt, "8.8.8.8", "")
		requirePolicyLookup(t, rt, "10.101.0.25", "")
		if !routes.has("0.0.0.0/0") {
			t.Fatal("fixture did not retain the failed default deletion")
		}
		routes.failure = nil
		routes.mu.Lock()
		routes.installed["192.0.2.0/24"] = true // Unrelated adapter route is not routing-table-owned.
		routes.mu.Unlock()
		if err := rt.CloseRoutes(tun); err != nil {
			t.Fatal(err)
		}
		if routes.has("0.0.0.0/0") || !routes.has("192.0.2.0/24") || routes.count("delete", "192.0.2.0/24") != 0 {
			t.Fatal("cleanup missed owned remnants or touched an unowned route")
		}
	})
}

func TestRouteCallbacksReadStateWithoutLocks(t *testing.T) {
	rt := NewRoutingTable()
	tun, routes := newPolicyRouteTun(t)
	pid := peer.ID("callback-gateway")
	nativeCallbacks, notifications := 0, 0
	routes.observe = func(operation, cidr string) {
		nativeCallbacks++
		_, accepted := policyPeerSnapshot(rt, pid)
		if len(accepted) != 0 {
			t.Errorf("%s callback saw an uninstalled or rejected route: %v", operation, accepted)
		}
		if _, ok := rt.LookupPeer(net.ParseIP("10.100.1.25")); ok {
			t.Errorf("%s callback forwarded an uninstalled or rejected route", operation)
		}
		_ = rt.ShouldAcceptSubnet(cidr)
	}
	rt.SetOnRoutesChanged(func() {
		notifications++
		_, _ = policyPeerSnapshot(rt, pid)
		// This acquires reconcileMu as well as Mu, proving notifications are
		// delivered after both locks are released. Initialization must fail.
		if err := rt.SetRouteFilter(nil, false); err == nil {
			t.Error("reinitialized a nonempty routing table from notification")
		}
	})
	done := make(chan error, 1)
	go func() {
		if err := rt.RegisterPeer(pid, "10.200.0.1/24", []string{"10.100.1.0/24"}, tun); err != nil {
			done <- err
			return
		}
		done <- rt.ApplyRouteFilter([]string{"10.100.1.0/24"}, false, tun)
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("native route callback or route notification deadlocked on routing locks")
	}
	if nativeCallbacks != 2 || notifications != 2 {
		t.Fatalf("callbacks = %d, notifications = %d", nativeCallbacks, notifications)
	}
	requirePolicyLookup(t, rt, "10.200.0.1", pid)
}

func TestRouteExitActivationValidator(t *testing.T) {
	rt := NewRoutingTable()
	tun, routes := newPolicyRouteTun(t)
	if err := rt.SetRouteFilter(nil, true); err != nil {
		t.Fatal(err)
	}
	stale := errors.New("selected physical interface is no longer usable")
	usable, validations := false, 0
	rt.SetExitValidator(func() error {
		validations++
		_ = rt.ShouldAcceptSubnet("0.0.0.0/0")
		if !usable {
			return stale
		}
		return nil
	})
	pid := peer.ID("protected-exit")
	if err := rt.RegisterPeer(pid, "10.200.0.1/24", []string{"0.0.0.0/0"}, tun); !errors.Is(err, stale) {
		t.Fatalf("exit validation failure = %v", err)
	}
	if routes.count("add", "0.0.0.0/0") != 0 {
		t.Fatal("unsafe exit capture reached the adapter")
	}
	requirePolicyLookup(t, rt, "8.8.8.8", "")
	usable = true
	if err := rt.RegisterPeer(pid, "10.200.0.1/24", []string{"0.0.0.0/0"}, tun); err != nil {
		t.Fatal(err)
	}
	if validations != 2 || routes.count("add", "0.0.0.0/0") != 1 {
		t.Fatalf("validations = %d, default adds = %d", validations, routes.count("add", "0.0.0.0/0"))
	}
	requirePolicyLookup(t, rt, "8.8.8.8", pid)
	if err := rt.ApplyRouteFilter(nil, false, tun); err != nil {
		t.Fatal(err)
	}
	usable = false
	if err := rt.ApplyRouteFilter(nil, true, tun); !errors.Is(err, stale) {
		t.Fatalf("live exit validation failure = %v", err)
	}
	if rt.ShouldAcceptSubnet("0.0.0.0/0") || routes.has("0.0.0.0/0") {
		t.Fatal("failed activation did not restore disabled exit policy")
	}
}

func TestRouteRetainedExitRequiresRevalidation(t *testing.T) {
	rt := NewRoutingTable()
	tun, routes := newPolicyRouteTun(t)
	if err := rt.SetRouteFilter(nil, true); err != nil {
		t.Fatal(err)
	}
	stale := errors.New("physical interface became unavailable")
	usable := true
	rt.SetExitValidator(func() error {
		if !usable {
			return stale
		}
		return nil
	})
	first, second := peer.ID("original-exit"), peer.ID("replacement-exit")
	if err := rt.RegisterPeer(first, "", []string{"0.0.0.0/0"}, tun); err != nil {
		t.Fatal(err)
	}
	deleteFailure := errors.New("default delete failed")
	routes.failure = func(operation, cidr string) error {
		if operation == "delete" {
			return deleteFailure
		}
		return nil
	}
	if err := rt.UnregisterPeer(first, tun); !errors.Is(err, deleteFailure) {
		t.Fatalf("unregister = %v", err)
	}
	usable = false
	if err := rt.RegisterPeer(second, "", []string{"0.0.0.0/0"}, tun); !errors.Is(err, stale) {
		t.Fatalf("retained exit reactivation = %v", err)
	}
	_, accepted := policyPeerSnapshot(rt, second)
	if len(accepted) != 0 {
		t.Fatalf("unsafe retained exit reported accepted: %v", accepted)
	}
	requirePolicyLookup(t, rt, "8.8.8.8", "")
	usable = true
	if err := rt.RegisterPeer(second, "", []string{"0.0.0.0/0"}, tun); err != nil {
		t.Fatal(err)
	}
	requirePolicyLookup(t, rt, "8.8.8.8", second)
	if routes.count("add", "0.0.0.0/0") != 1 {
		t.Fatal("reactivating a retained installed exit redundantly added it")
	}
	routes.failure = nil
	if err := rt.CloseRoutes(tun); err != nil {
		t.Fatal(err)
	}
}
