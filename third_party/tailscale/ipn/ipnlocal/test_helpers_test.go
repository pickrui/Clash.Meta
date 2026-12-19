// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package ipnlocal

import (
	"encoding/binary"
	"net/netip"
	"testing"

	"go4.org/mem"

	storemem "github.com/metacubex/tailscale/ipn/store/mem"
	"github.com/metacubex/tailscale/net/netmon"
	"github.com/metacubex/tailscale/net/tsdial"
	"github.com/metacubex/tailscale/tailcfg"
	"github.com/metacubex/tailscale/tsd"
	"github.com/metacubex/tailscale/types/key"
	"github.com/metacubex/tailscale/types/logger"
	"github.com/metacubex/tailscale/types/logid"
	"github.com/metacubex/tailscale/types/netmap"
	"github.com/metacubex/tailscale/wgengine"
)

func TestRoutedEchoRejectsFormerSource(t *testing.T) {
	var nb nodeBackend
	a, b := makeNodeKeyFromID(1), makeNodeKeyFromID(2)
	ip := netip.MustParseAddr("10.17.0.1")
	pfx := netip.MustParsePrefix("10.17.0.0/16")
	nb.recordEchoSourceLocked(pfx, a)
	if !nb.echoSourceLocked(ip, a) || nb.echoSourceLocked(ip, b) {
		t.Fatal("incorrect source owner")
	}
	nb.recordEchoSourceLocked(pfx, b)
	nb.recordEchoSourceLocked(pfx, a)
	if nb.echoSourceLocked(ip, a) || nb.echoSourceLocked(ip, b) {
		t.Fatal("ambiguous source survived a handover")
	}
	if !nb.echoSourceLocked(netip.MustParseAddr("10.18.0.1"), b) {
		t.Fatal("unrelated route rejected")
	}
}

func TestRoutedEchoWatchTracksLivenessAndAuthority(t *testing.T) {
	b := newTestLocalBackend(t)
	b.RestrictPeerSources()
	nb := b.currentNode()
	exit := func(id tailcfg.NodeID, stable tailcfg.StableNodeID, ip string, online bool) tailcfg.NodeView {
		p := netip.MustParsePrefix(ip)
		return (&tailcfg.Node{ID: id, User: 1, StableID: stable, Key: makeNodeKeyFromID(id), DiscoKey: makeDiscoKeyFromID(id),
			Addresses: []netip.Prefix{p}, AllowedIPs: []netip.Prefix{p, netip.MustParsePrefix("0.0.0.0/0")}, Online: &online}).View()
	}
	install := func(profile bool) {
		nm := &netmap.NetworkMap{Peers: []tailcfg.NodeView{exit(1, "first", "100.68.0.1/32", true), exit(2, "other", "100.68.0.2/32", false)}}
		if profile {
			nm.UserProfiles = map[tailcfg.UserID]tailcfg.UserProfileView{1: (&tailcfg.UserProfile{ID: 1}).View()}
		}
		nb.SetNetMap(nm)
	}
	install(true)
	nb.updateRouteManagerPrefs(routePrefs{RouteAll: true, ExitNodeSelected: true, ExitNodeID: "first"})
	dst := netip.MustParseAddr("203.0.113.24")
	watch := func(auto bool) *EchoWatch {
		_, owner, path := b.EchoGateway(dst, auto)
		w := b.WatchEcho(dst, auto, owner, path)
		if w == nil {
			t.Fatal("missing exit watch")
		}
		t.Cleanup(w.Close)
		return w
	}
	change := func(id tailcfg.NodeID, online bool) {
		muts, ok := netmap.NodeMutationsFromPatch(&tailcfg.PeerChange{NodeID: id, Online: &online})
		if !ok || len(muts) == 0 {
			t.Fatal("invalid online delta")
		}
		if _, ok := nb.UpdateNetmapDelta(muts); !ok {
			t.Fatal("unhandled online delta")
		}
	}
	auto, pinned := watch(true), watch(false)
	change(2, true)
	change(2, false)
	if auto.Current() || !pinned.Current() {
		t.Fatal("temporary second exit must retire auto only")
	}
	change(1, false)
	change(1, true)
	if pinned.Current() {
		t.Fatal("temporary loss of selected exit was ignored")
	}
	user := watch(false)
	install(false)
	install(true)
	if user.Current() {
		t.Fatal("removed user profile revived an old echo")
	}
	watch(true)
}

func makeNodeKeyFromID(nodeID tailcfg.NodeID) key.NodePublic {
	raw := make([]byte, 32)
	binary.BigEndian.PutUint64(raw[24:], uint64(nodeID))
	return key.NodePublicFromRaw32(mem.B(raw))
}

func makeDiscoKeyFromID(nodeID tailcfg.NodeID) key.DiscoPublic {
	raw := make([]byte, 32)
	binary.BigEndian.PutUint64(raw[24:], uint64(nodeID))
	return key.DiscoPublicFromRaw32(mem.B(raw))
}

func newTestLocalBackend(t testing.TB) *LocalBackend {
	sys := tsd.NewSystem()
	sys.Set(new(storemem.Store))

	eng, err := wgengine.NewFakeUserspaceEngine(
		logger.Discard,
		sys.Set,
		sys.HealthTracker.Get(),
		sys.UserMetricsRegistry(),
		sys.Bus.Get(),
	)
	if err != nil {
		t.Fatalf("NewFakeUserspaceEngine: %v", err)
	}
	t.Cleanup(eng.Close)
	sys.Set(eng)

	if _, ok := sys.Dialer.GetOK(); !ok {
		dialer := tsdial.NewDialer(netmon.NewStatic())
		dialer.SetBus(sys.Bus.Get())
		sys.Set(dialer)
	}

	lb, err := NewLocalBackend(logger.Discard, logid.PublicID{}, sys, 0)
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}
	t.Cleanup(lb.Shutdown)
	return lb
}
