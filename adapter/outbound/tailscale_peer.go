//go:build with_gvisor && !no_tailscale

package outbound

import (
	"context"
	"crypto/rand"
	"errors"
	"math"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/metacubex/tailscale/ipn"
	"github.com/metacubex/tailscale/ipn/ipnstate"
	"github.com/metacubex/tailscale/tailcfg"
)

var errPeerUnavailable = errors.New("tailscale peer unavailable")

type observedPeer struct {
	id      tailcfg.StableNodeID
	ticket  string
	lastTCP atomic.Int64
}

type peerIndex struct {
	observed time.Time
	byIP     map[netip.Addr]*observedPeer
}

func (i *peerIndex) lookup(peer *ipnstate.PeerStatus) *observedPeer {
	if i == nil || peer.ID == "" || len(peer.TailscaleIPs) == 0 {
		return nil
	}
	tracked := i.byIP[peer.TailscaleIPs[0]]
	if tracked == nil || tracked.id != peer.ID {
		return nil
	}
	return tracked
}

// The route watcher debounces startup notifications. Prime the first dial
// from the local API without waiting for a route refresh.
func (s *tailscaleSession) peersForDial(ctx context.Context) *peerIndex {
	if index := s.peers.Load(); index != nil && len(index.byIP) > 0 {
		return index
	}
	s.firstDial.Do(func() {
		ctx, cancel := context.WithTimeout(ctx, 150*time.Millisecond)
		defer cancel()
		client, err := s.server.LocalClient()
		if err != nil {
			return
		}
		observed := time.Now()
		if status, err := client.Status(ctx); err == nil {
			s.trackPeers(status, observed)
		}
	})
	return s.peers.Load()
}

// Dialers keep the pre-dial index. A late completion cannot mark an IP's new owner.
func (i *peerIndex) connected(addr netip.Addr) {
	if peer := i.byIP[addr]; peer != nil {
		peer.lastTCP.Store(time.Now().UnixMilli())
	}
}

func (s *tailscaleSession) trackPeers(status *ipnstate.Status, observed time.Time) *peerIndex {
	for {
		prev := s.peers.Load()
		if prev != nil && prev.observed.After(observed) {
			return prev
		}
		next := &peerIndex{observed: observed, byIP: make(map[netip.Addr]*observedPeer, len(status.Peer))}
		if status.BackendState == ipn.Running.String() {
			for _, peer := range status.Peer {
				if peer.ID == "" || len(peer.TailscaleIPs) == 0 || status.Self != nil && status.Self.ID == peer.ID {
					continue
				}
				tracked := prev.lookup(peer)
				if tracked == nil {
					tracked = &observedPeer{id: peer.ID, ticket: rand.Text()}
				}
				for _, addr := range peer.TailscaleIPs {
					next.byIP[addr] = tracked
				}
			}
		}
		if s.peers.CompareAndSwap(prev, next) {
			return next
		}
	}
}

func (s *tailscaleSession) locatePeer(ctx context.Context, client peerClient, ticket string) (netip.Addr, error) {
	status, err := client.Status(ctx)
	if err != nil {
		return netip.Addr{}, err
	}
	if status.BackendState != ipn.Running.String() || s.isClosed() || status.Self != nil && status.Self.Expired {
		return netip.Addr{}, errPeerUnavailable
	}
	index := s.peers.Load()
	for _, peer := range status.Peer {
		if tracked := index.lookup(peer); tracked != nil && tracked.ticket == ticket && !peer.Expired && (status.Self == nil || status.Self.ID != peer.ID) {
			return peer.TailscaleIPs[0], nil
		}
	}
	return netip.Addr{}, errPeerUnavailable
}

type peerClient interface {
	Status(context.Context) (*ipnstate.Status, error)
	Ping(context.Context, netip.Addr, tailcfg.PingType) (*ipnstate.PingResult, error)
}

func (t *Tailscale) PingDevice(ctx context.Context, ticket string) (*TailscalePing, error) {
	session := t.currentSession()
	if session == nil || session.isClosed() || !session.isStarted() {
		return nil, errTailscaleNotRunning
	}
	client, err := session.server.LocalClient()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(session.ctx, cancel)
	defer stop()
	return session.pingDevice(ctx, client, ticket)
}

func (s *tailscaleSession) pingDevice(ctx context.Context, client peerClient, ticket string) (*TailscalePing, error) {
	addr, err := s.locatePeer(ctx, client, ticket)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	result, err := client.Ping(ctx, addr, tailcfg.PingDisco)
	if errors.Is(err, context.DeadlineExceeded) && !s.isClosed() {
		return &TailscalePing{TimedOut: true}, nil
	}
	if err != nil {
		return nil, err
	}
	if result == nil || result.Err != "" || result.IsLocalIP ||
		result.IP != addr.String() || result.NodeIP != addr.String() ||
		!(result.LatencySeconds > 0) || math.IsInf(result.LatencySeconds*1000, 0) {
		return nil, errPeerUnavailable
	}
	current, err := s.locatePeer(ctx, client, ticket)
	if err != nil {
		return nil, err
	}
	if current != addr {
		return nil, errPeerUnavailable
	}
	ping := &TailscalePing{Millis: result.LatencySeconds * 1000, Path: "unknown"}
	switch {
	case result.PeerRelay != "":
		ping.Path = "peer"
	case result.Endpoint != "":
		ping.Path = "direct"
	case result.DERPRegionID > 0:
		ping.Path = "derp"
		ping.Region = result.DERPRegionCode
	}
	return ping, nil
}
