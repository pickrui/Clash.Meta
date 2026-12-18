// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package ipnlocal

import (
	"net/netip"
	"testing"

	"github.com/metacubex/tailscale/tailcfg"
	"github.com/metacubex/tailscale/types/netmap"
)

func TestResolveMagicDNS(t *testing.T) {
	b := newTestLocalBackend(t)

	nm := &netmap.NetworkMap{
		SelfNode: (&tailcfg.Node{
			ID:       1,
			Name:     "self.tail-scale.ts.net.",
			Key:      makeNodeKeyFromID(1),
			DiscoKey: makeDiscoKeyFromID(1),
			Addresses: []netip.Prefix{
				netip.MustParsePrefix("100.64.0.1/32"),
				netip.MustParsePrefix("fd7a:115c:a1e0::1/128"),
			},
		}).View(),
		Peers: []tailcfg.NodeView{
			(&tailcfg.Node{
				ID:       2,
				Name:     "peer1.tail-scale.ts.net.",
				Key:      makeNodeKeyFromID(2),
				DiscoKey: makeDiscoKeyFromID(2),
				Addresses: []netip.Prefix{
					netip.MustParsePrefix("100.64.0.2/32"),
					netip.MustParsePrefix("fd7a:115c:a1e0::2/128"),
				},
			}).View(),
			(&tailcfg.Node{
				ID:       3,
				Name:     "v6only.tail-scale.ts.net.",
				Key:      makeNodeKeyFromID(3),
				DiscoKey: makeDiscoKeyFromID(3),
				Addresses: []netip.Prefix{
					netip.MustParsePrefix("fd7a:115c:a1e0::3/128"),
				},
			}).View(),
		},
		DNS: tailcfg.DNSConfig{
			ExtraRecords: []tailcfg.DNSRecord{
				{Name: "svc-foo.tail-scale.ts.net.", Value: "100.11.22.33"},
			},
		},
	}
	nm.Domain = "tail-scale.ts.net"
	b.currentNode().SetNetMap(nm)

	tests := []struct {
		name    string
		host    string
		network string
		wantIP  string
		wantOK  bool
	}{
		{name: "fqdn", host: "peer1.tail-scale.ts.net", network: "tcp", wantIP: "100.64.0.2", wantOK: true},
		{name: "short_name", host: "peer1", network: "tcp", wantIP: "100.64.0.2", wantOK: true},
		{name: "self_fqdn", host: "self.tail-scale.ts.net", network: "tcp", wantIP: "100.64.0.1", wantOK: true},
		{name: "self_short", host: "self", network: "tcp", wantIP: "100.64.0.1", wantOK: true},
		{name: "tcp4", host: "peer1", network: "tcp4", wantIP: "100.64.0.2", wantOK: true},
		{name: "tcp6", host: "peer1", network: "tcp6", wantIP: "fd7a:115c:a1e0::2", wantOK: true},
		{name: "v6only_tcp", host: "v6only", network: "tcp", wantIP: "fd7a:115c:a1e0::3", wantOK: true},
		{name: "v6only_tcp4_miss", host: "v6only", network: "tcp4", wantOK: false},
		{name: "extra_record", host: "svc-foo.tail-scale.ts.net", network: "tcp", wantIP: "100.11.22.33", wantOK: true},
		{name: "extra_record_tcp6_miss", host: "svc-foo.tail-scale.ts.net", network: "tcp6", wantOK: false},
		{name: "unknown", host: "nope", network: "tcp", wantOK: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ip, ok := b.resolveMagicDNS(tt.host, tt.network)
			if ok != tt.wantOK {
				t.Fatalf("resolveMagicDNS(%q, %q): ok=%v, want %v", tt.host, tt.network, ok, tt.wantOK)
			}
			if ok && ip.String() != tt.wantIP {
				t.Fatalf("resolveMagicDNS(%q, %q): ip=%v, want %v", tt.host, tt.network, ip, tt.wantIP)
			}
		})
	}
}

func TestRestrictedIngressOwner(t *testing.T) {
	b := newTestLocalBackend(t)
	b.RestrictPeerSources()
	nb := b.currentNode()
	p4, p6 := netip.MustParsePrefix("100.64.0.2/32"), netip.MustParsePrefix("fd7a:115c:a1e0::2/128")
	a := &tailcfg.Node{ID: 2, StableID: "a", Key: makeNodeKeyFromID(2), DiscoKey: makeDiscoKeyFromID(2), Addresses: []netip.Prefix{p4, p6}, AllowedIPs: []netip.Prefix{p4, p6}}
	x := &tailcfg.Node{ID: 3, StableID: "x", Key: makeNodeKeyFromID(3), DiscoKey: makeDiscoKeyFromID(3), Addresses: []netip.Prefix{netip.MustParsePrefix("100.64.0.3/32")}, AllowedIPs: []netip.Prefix{p4, p6, netip.MustParsePrefix("100.64.0.3/32"), netip.MustParsePrefix("192.168.1.0/24")}}
	vip := netip.MustParsePrefix("100.100.5.5/32")
	x.AllowedIPs = append(x.AllowedIPs, vip, netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0"))
	nb.SetNetMap(&netmap.NetworkMap{SelfNode: (&tailcfg.Node{ID: 1, Key: makeNodeKeyFromID(1)}).View(), Peers: []tailcfg.NodeView{a.View(), x.View()}})
	nb.updateRouteManagerPrefs(routePrefs{RouteAll: true, ExitNodeSelected: true, ExitNodeID: x.StableID})
	for _, node := range []*tailcfg.Node{a, x} {
		routes, ok := b.peerAllowedIPs(node.Key)
		if !ok {
			t.Fatal("missing peer")
		}
		for _, addr := range []netip.Addr{p4.Addr(), p6.Addr()} {
			match := false
			for _, route := range routes {
				match = match || route.Contains(addr)
			}
			if match != (node == a) {
				t.Fatalf("peer %s: %v for %s", node.StableID, routes, addr)
			}
		}
	}
	routes, _ := b.peerAllowedIPs(x.Key)
	for addr, want := range map[string]bool{"::ffff:100.64.0.2": false, "100.64.0.123": false, "fd7a:115c:a1e0::123": false, "1.1.1.1": true, "2606:4700:4700::1111": true, "192.168.1.1": true} {
		ok := false
		for _, r := range routes {
			ok = ok || r.Contains(netip.MustParseAddr(addr))
		}
		if ok != want {
			t.Fatalf("exit route %s: %t", addr, ok)
		}
	}
	found := false
	for _, r := range routes {
		found = found || r.Contains(vip.Addr())
	}
	if !found || nb.ingress[vip.Addr()] != nil {
		t.Fatal("service VIP lost or grantable")
	}
	old := nb.ingress[p4.Addr()]
	dup := x.View().AsStruct()
	dup.Addresses = append(dup.Addresses, p4)
	upsert := func(p *tailcfg.Node) {
		res, ok := nb.UpdateNetmapDelta([]netmap.NodeMutation{netmap.NodeMutationUpsert{Node: p.View()}})
		if !ok {
			t.Fatal("delta")
		}
		if _, seen := res.ChangedAllowedIPs[a.Key]; !seen {
			t.Fatal("peer not resynced")
		}
	}
	upsert(dup)
	if nb.ingress[p4.Addr()] != nil {
		t.Fatal("ambiguous owner")
	}
	upsert(x)
	if nb.ingress[p4.Addr()] == nil || nb.ingress[p4.Addr()] == old {
		t.Fatal("stale authorization")
	}
	rotated := a.View().AsStruct()
	rotated.Key = makeNodeKeyFromID(4)
	upsert(rotated)
	upsert(a)
	if !nb.firstOwner[p4.Addr()].IsZero() {
		t.Fatal("reused key restored old grantability")
	}
	nb.SetNetMap(&netmap.NetworkMap{SelfNode: (&tailcfg.Node{ID: 1, Key: makeNodeKeyFromID(1), Addresses: []netip.Prefix{p4}}).View(), Peers: []tailcfg.NodeView{a.View()}})
	if nb.ingress[p4.Addr()] != nil {
		t.Fatal("self conflict")
	}
}
