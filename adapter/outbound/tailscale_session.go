//go:build with_gvisor && !no_tailscale

package outbound

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/component/tailnet"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"

	"github.com/metacubex/tailscale/ipn"
	"github.com/metacubex/tailscale/ipn/ipnstate"
	"github.com/metacubex/tailscale/tailcfg"
	"github.com/metacubex/tailscale/tsnet"
)

// Every config apply parses a new outbound. Sessions are pooled by state
// directory so an unchanged outbound keeps its connection across applies and
// two tsnet servers never run on one node identity.
var tailscaleSessionLinger = time.Minute

const (
	tailscaleRoutesDebounce  = time.Second
	tailscaleRoutesRefresh   = time.Minute
	tailscaleStatusTimeout   = 5 * time.Second
	tailscaleStateFileName   = "tailscaled.state"
	tailscaleWatchRetryDelay = time.Second
)

// tailscaleOutboundSeq orders outbounds by parse time: a later outbound may
// replace the session of an earlier one, never the reverse.
var tailscaleOutboundSeq atomic.Uint64

type tailscaleSessionPool struct {
	mu    sync.Mutex
	byDir map[string]*tailscaleSession
	// closing holds the last session taken out of byDir, so the next server on
	// that directory starts only after the previous one released it.
	closing map[string]*tailscaleSession
	// forgotten maps a removed directory to the last outbound parsed before
	// its removal; only outbounds parsed later may use it again.
	forgotten map[string]uint64
}

var tailscaleSessions = newTailscaleSessionPool()

func newTailscaleSessionPool() *tailscaleSessionPool {
	return &tailscaleSessionPool{
		byDir:     map[string]*tailscaleSession{},
		closing:   map[string]*tailscaleSession{},
		forgotten: map[string]uint64{},
	}
}

func (p *tailscaleSessionPool) acquire(stateDir, key string, seq uint64, create func() *tailscaleSession) (*tailscaleSession, error) {
	p.mu.Lock()
	if removedAt, ok := p.forgotten[stateDir]; ok && seq <= removedAt {
		p.mu.Unlock()
		return nil, errTailscaleRemoved
	}
	current := p.byDir[stateDir]
	if current != nil && !current.isClosed() {
		if current.key == key {
			current.ownerSeq = max(current.ownerSeq, seq)
			current.refs++
			if current.linger != nil {
				current.linger.Stop()
				current.linger = nil
			}
			p.mu.Unlock()
			return current, nil
		}
		if seq < current.ownerSeq {
			p.mu.Unlock()
			return nil, errTailscaleSuperseded
		}
	}
	session := create()
	session.refs = 1
	session.ownerSeq = seq
	if current != nil {
		p.closing[stateDir] = current
	}
	if closing := p.closing[stateDir]; closing != nil {
		session.predecessor = closing.done
	}
	p.byDir[stateDir] = session
	p.mu.Unlock()
	if current != nil {
		go p.close(current, errTailscaleSuperseded)
	}
	return session, nil
}

// peek returns the pooled session without taking a reference.
func (p *tailscaleSessionPool) peek(stateDir, key string) *tailscaleSession {
	p.mu.Lock()
	defer p.mu.Unlock()
	if current := p.byDir[stateDir]; current != nil && current.key == key && !current.isClosed() {
		return current
	}
	return nil
}

// takeLocked removes session from the pool and records it as closing.
func (p *tailscaleSessionPool) takeLocked(session *tailscaleSession) bool {
	if p.byDir[session.stateDir] != session {
		return false
	}
	delete(p.byDir, session.stateDir)
	p.closing[session.stateDir] = session
	return true
}

func (p *tailscaleSessionPool) release(session *tailscaleSession) {
	p.mu.Lock()
	defer p.mu.Unlock()
	session.refs--
	if session.refs > 0 || session.isClosed() {
		return
	}
	session.linger = time.AfterFunc(tailscaleSessionLinger, func() {
		p.mu.Lock()
		taken := session.refs == 0 && p.takeLocked(session)
		p.mu.Unlock()
		if taken {
			p.close(session, errTailscaleClosed)
		}
	})
}

// retire closes a session whose outbounds should start a fresh one on their
// next use, keeping the configured options that a logout discards.
func (p *tailscaleSessionPool) retire(session *tailscaleSession) {
	p.mu.Lock()
	p.takeLocked(session)
	p.mu.Unlock()
	p.close(session, errTailscaleRetired)
}

func (p *tailscaleSessionPool) close(session *tailscaleSession, reason error) {
	session.close(reason)
	p.mu.Lock()
	if p.closing[session.stateDir] == session {
		delete(p.closing, session.stateDir)
	}
	p.mu.Unlock()
}

func (p *tailscaleSessionPool) drop(session *tailscaleSession) {
	p.mu.Lock()
	if p.takeLocked(session) {
		delete(p.closing, session.stateDir)
	}
	p.mu.Unlock()
}

func (p *tailscaleSessionPool) forget(stateDir string) {
	p.mu.Lock()
	p.forgotten[stateDir] = tailscaleOutboundSeq.Load()
	if current := p.byDir[stateDir]; current != nil {
		p.takeLocked(current)
	}
	closing := p.closing[stateDir]
	p.mu.Unlock()
	if closing != nil {
		p.close(closing, errTailscaleRemoved)
	}
}

// ForgetTailscaleState stops the session of a removed network and deletes its
// node identity. Outbounds parsed before the removal can no longer use it.
func ForgetTailscaleState(stateDir string) error {
	resolved, err := resolveTailscaleStateDir(stateDir)
	if err != nil {
		return err
	}
	tailscaleSessions.forget(resolved)
	return os.RemoveAll(resolved)
}

func resolveTailscaleStateDir(stateDir string) (string, error) {
	if strings.TrimSpace(stateDir) == "" {
		return "", errors.New("missing tailscale state-dir")
	}
	resolved := filepath.Clean(C.Path.Resolve(stateDir))
	if !C.Path.IsSafePath(resolved) {
		return "", C.Path.ErrNotSafePath(resolved)
	}
	return resolved, nil
}

// tailscaleSignedIn reports whether the state directory holds a login
// profile. The file exists as soon as tsnet starts, and a logout keeps the
// machine key while deleting the profile.
func tailscaleSignedIn(stateDir string) bool {
	data, err := os.ReadFile(filepath.Join(stateDir, tailscaleStateFileName))
	if err != nil {
		return false
	}
	var state map[ipn.StateKey][]byte
	if json.Unmarshal(data, &state) != nil {
		return false
	}
	var profiles map[string]json.RawMessage
	return json.Unmarshal(state[ipn.KnownProfilesStateKey], &profiles) == nil && len(profiles) > 0
}

type tailscaleSession struct {
	stateDir  string
	key       string
	option    TailscaleOption
	authKey   string
	newServer func(authKey string) *tsnet.Server

	// ownerSeq, predecessor, refs and linger are guarded by the pool.
	ownerSeq    uint64
	predecessor <-chan struct{}
	refs        int
	linger      *time.Timer

	ctx    context.Context
	cancel context.CancelFunc

	// mu serializes Start and Close, which tsnet forbids running concurrently.
	mu            sync.Mutex
	server        *tsnet.Server
	started       bool
	serverRunning bool
	closeErr      error
	closed        atomic.Bool
	done          chan struct{}

	backendInitOnce sync.Once
	backendInitCh   chan struct{}
	backendInitErr  error

	access            sessionAccess
	echo              echoState
	ordinaryFragments peerFragments
	exitMu            sync.Mutex
	activeExit        atomic.Pointer[tailcfg.StableNodeID]
	firstDial         sync.Once
	peers             atomic.Pointer[peerIndex]
	routes            atomic.Pointer[tailnet.Routes]
	refreshRoutes     chan struct{}
}

func newTailscaleSession(option TailscaleOption, key, authKey string, newServer func(string) *tsnet.Server) *tailscaleSession {
	ctx, cancel := context.WithCancel(context.Background())
	return &tailscaleSession{
		stateDir:      option.StateDir,
		key:           key,
		option:        option,
		authKey:       authKey,
		newServer:     newServer,
		ctx:           ctx,
		cancel:        cancel,
		done:          make(chan struct{}),
		backendInitCh: make(chan struct{}),
		refreshRoutes: make(chan struct{}, 1),
	}
}

func (s *tailscaleSession) Routes() *tailnet.Routes {
	if s.isClosed() {
		return nil
	}
	return s.routes.Load()
}

func (s *tailscaleSession) isClosed() bool {
	return s.closed.Load()
}

func (s *tailscaleSession) closeError() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closeErr == nil {
		return errTailscaleClosed
	}
	return s.closeErr
}

func (s *tailscaleSession) isStarted() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.started
}

// start launches tsnet once, after any previous server on the directory has
// stopped, using the auth key the session was created with.
func (s *tailscaleSession) start() (startedNow bool, err error) {
	if s.predecessor != nil {
		select {
		case <-s.predecessor:
		case <-s.ctx.Done():
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.isClosed() {
		return false, s.closeErr
	}
	if s.started {
		return false, nil
	}
	s.started = true
	s.server = s.newServer(s.authKey)
	s.server.PeerIngress = s.receivePeerPacket
	s.server.PeerFilterChanged = s.peerFilterChanged
	if err = s.server.Start(); err != nil {
		s.failLocked(err)
		return true, err
	}
	s.serverRunning = true
	tailnetListeners.Store(s, struct{}{})
	s.installIngress()
	ctx, cancel := context.WithTimeout(s.ctx, 30*time.Second)
	defer cancel()
	if err = s.applyPrefs(ctx); err != nil {
		s.failLocked(err)
		return true, err
	}
	go s.watchBackendState()
	go s.watchRoutes()
	return true, nil
}

// tailscaleStartError is the close reason of a session that could not start.
type tailscaleStartError struct{ error }

func (e tailscaleStartError) Unwrap() error { return e.error }

// failLocked retires a session that could not start, so the next config
// apply, Login or unattended Warm builds a fresh one instead of inheriting the
// failure.
func (s *tailscaleSession) failLocked(err error) {
	s.closeLocked(tailscaleStartError{err})
	tailscaleSessions.drop(s)
}

func (s *tailscaleSession) close(reason error) {
	if s.predecessor != nil {
		<-s.predecessor
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closeLocked(reason)
}

func (s *tailscaleSession) closeLocked(reason error) {
	if s.closed.Load() {
		return
	}
	s.closeErr = reason
	s.closed.Store(true)
	_ = s.revoke(0)
	s.cancel()
	s.setBackendInitialized(reason)
	s.routes.Store(nil)
	if s.serverRunning {
		s.serverRunning = false
		tailnetListeners.Delete(s)
		if err := s.server.Close(); err != nil {
			log.Warnln("[Tailscale] close %s: %v", s.stateDir, err)
		}
	}
	close(s.done)
}

func (s *tailscaleSession) setBackendInitialized(err error) {
	s.backendInitOnce.Do(func() {
		s.backendInitErr = err
		close(s.backendInitCh)
	})
}

func (s *tailscaleSession) waitBackendInitialized(ctx context.Context) error {
	select {
	case <-s.backendInitCh:
		return s.backendInitErr
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *tailscaleSession) watchBackendState() {
	lc, err := s.server.LocalClient()
	if err != nil {
		s.setBackendInitialized(err)
		return
	}
	watcher, err := lc.WatchIPNBus(s.ctx, ipn.NotifyInitialState)
	if err != nil {
		s.setBackendInitialized(err)
		return
	}
	defer watcher.Close()

	backendInitialized := false
	exitNodeNeedsStatus := tailscaleExitNodeNeedsStatus(s.option)
	for {
		n, err := watcher.Next()
		if err != nil {
			s.setBackendInitialized(err)
			return
		}
		if n.State == nil {
			continue
		}

		if *n.State != ipn.NoState && !backendInitialized {
			s.setBackendInitialized(nil)
			backendInitialized = true
			if !exitNodeNeedsStatus {
				return
			}
		}
		if exitNodeNeedsStatus && *n.State == ipn.Running {
			if err := s.applyExitNodePrefs(s.ctx); err != nil {
				log.Warnln("[Tailscale](%s) set exit node failed: %v", s.stateDir, err)
			}
			return
		}
	}
}

func (s *tailscaleSession) applyPrefs(ctx context.Context) error {
	mp := buildTailscaleMaskedPrefs(s.option)
	lc, err := s.server.LocalClient()
	if err != nil {
		return err
	}
	_, err = lc.EditPrefs(ctx, mp)
	return err
}

func hasExitAddress(p *ipnstate.PeerStatus) bool {
	for _, addr := range p.TailscaleIPs {
		if addr.IsValid() && !addr.IsUnspecified() && addr.Zone() == "" {
			return true
		}
	}
	return false
}

func resolveTailnetExit(selector string, status *ipnstate.Status) tailcfg.StableNodeID {
	wanted := tailnet.NormalizeName(strings.TrimSpace(selector))
	if wanted == "" || wanted == "none" {
		return ""
	}
	ip, _ := netip.ParseAddr(wanted)
	var selected *ipnstate.PeerStatus
	suffix := tailscaleMagicDNSSuffix(status)
	for _, p := range status.Peer {
		if p == nil || !p.ExitNodeOption || p.ID == "" || !hasExitAddress(p) {
			continue
		}
		name := tailnet.NormalizeName(p.DNSName)
		short, domain, hasDomain := strings.Cut(name, ".")
		if wanted == "auto" {
			if !p.Online || p.Expired {
				continue
			}
		} else if ip.IsValid() {
			match := false
			for _, addr := range p.TailscaleIPs {
				if ip.Unmap() == addr.Unmap() {
					match = true
					break
				}
			}
			if !match {
				continue
			}
		} else if !strings.EqualFold(string(p.ID), wanted) && name != wanted && !(hasDomain && suffix != "" && domain == suffix && short == wanted) {
			continue
		}
		if selected != nil {
			return ""
		}
		selected = p
	}
	if selected == nil || !selected.Online || selected.Expired {
		return ""
	}
	return selected.ID
}

func (s *tailscaleSession) applyExitNodePrefs(ctx context.Context) error {
	s.exitMu.Lock()
	defer s.exitMu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	lc, err := s.server.LocalClient()
	if err != nil {
		return err
	}
	status, err := lc.Status(ctx)
	if err != nil {
		return err
	}
	id := resolveTailnetExit(s.option.ExitNode, status)
	prefs, err := lc.GetPrefs(ctx)
	if err != nil {
		return err
	}
	lan := id != "" && s.option.ExitNodeAllowLANAccess != nil && *s.option.ExitNodeAllowLANAccess
	if prefs.ExitNodeID == id && !prefs.ExitNodeIP.IsValid() && prefs.ExitNodeAllowLANAccess == lan && prefs.AutoExitNode == "" {
		s.recordExit(id)
		return nil
	}
	mp := &ipn.MaskedPrefs{ExitNodeIDSet: true, ExitNodeIPSet: true, AutoExitNodeSet: true, ExitNodeAllowLANAccessSet: true}
	mp.ExitNodeID = id
	mp.ExitNodeAllowLANAccess = lan
	_, err = lc.EditPrefs(ctx, mp)
	if err == nil {
		s.recordExit(id)
	}
	return err
}

func (s *tailscaleSession) recordExit(id tailcfg.StableNodeID) {
	if previous := s.activeExit.Load(); previous == nil && id == "" || previous != nil && *previous == id {
		return
	}
	s.activeExit.Store(&id)
	if TailscaleExitChanged != nil {
		TailscaleExitChanged()
	}
}

func (s *tailscaleSession) watchRoutes() {
	lc, err := s.server.LocalClient()
	if err != nil {
		return
	}
	go s.refreshRoutesLoop()
	mask := ipn.NotifyInitialState | ipn.NotifyPeerChanges | ipn.NotifyPeerPatches | ipn.NotifyNoNetMap
	for s.ctx.Err() == nil {
		watcher, err := lc.WatchIPNBus(s.ctx, mask)
		if err != nil {
			select {
			case <-time.After(tailscaleWatchRetryDelay):
				continue
			case <-s.ctx.Done():
				return
			}
		}
		for {
			n, err := watcher.Next()
			if err != nil {
				break
			}
			if n.State == nil && n.SelfChange == nil && len(n.PeersChanged) == 0 && len(n.PeersRemoved) == 0 && (!tailscaleExitNodeNeedsStatus(s.option) || len(n.PeerChangedPatch) == 0) {
				continue
			}
			select {
			case s.refreshRoutes <- struct{}{}:
			default:
			}
		}
		_ = watcher.Close()
	}
}

func (s *tailscaleSession) refreshRoutesLoop() {
	ticker := time.NewTicker(tailscaleRoutesRefresh)
	defer ticker.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
		case <-s.refreshRoutes:
			// Coalesce the burst of notifications a netmap change produces.
			select {
			case <-time.After(tailscaleRoutesDebounce):
			case <-s.ctx.Done():
				return
			}
		}
		s.updateRoutes()
	}
}

func (s *tailscaleSession) updateRoutes() {
	lc, err := s.server.LocalClient()
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(s.ctx, tailscaleStatusTimeout)
	defer cancel()
	observed := time.Now()
	status, err := lc.Status(ctx)
	if err != nil {
		return
	}
	if g := s.access.current.Load(); g != nil && (status.BackendState != ipn.Running.String() || status.Self == nil || status.Self.ID != g.self.id || status.Self.Expired || !g.validFor(s)) {
		_ = s.revoke(g.owner)
	}
	s.trackPeers(status, observed)
	var dns tailcfg.DNSConfig
	if nm := s.server.IngressBackend().NetMapNoPeers(); nm != nil {
		dns = nm.DNS
	}
	s.routes.Store(tailnetRoutes(status, s.option.AcceptRoutes != nil && *s.option.AcceptRoutes, s.option.MagicDNSShortName != nil && *s.option.MagicDNSShortName, dns))
	if tailscaleExitNodeNeedsStatus(s.option) && status.BackendState != ipn.Running.String() {
		s.exitMu.Lock()
		s.recordExit("")
		s.exitMu.Unlock()
	}
	if tailscaleExitNodeNeedsStatus(s.option) && status.BackendState == ipn.Running.String() {
		if err := s.applyExitNodePrefs(ctx); err != nil && ctx.Err() == nil {
			log.Warnln("[Tailscale] refresh exit: %v", err)
		}
	}
}

func tailscaleMagicDNSSuffix(status *ipnstate.Status) string {
	if status.CurrentTailnet != nil && status.CurrentTailnet.MagicDNSSuffix != "" {
		return tailnet.NormalizeName(status.CurrentTailnet.MagicDNSSuffix)
	}
	return tailnet.NormalizeName(status.MagicDNSSuffix)
}

// buildTailnetRoutes lists peer addresses, their MagicDNS names and the short
// names no two peers share. The whole suffix is claimed only for a Tailscale
// assigned tailnet domain: a custom Headscale base domain may also serve
// public sites. With accepted routes, the subnets control made each peer the
// primary router for are claimed too, as the official client routes them.
// Exit traffic is left to explicit rules.
func tailnetRoutes(status *ipnstate.Status, acceptRoutes, shortNamesEnabled bool, dns tailcfg.DNSConfig) *tailnet.Routes {
	if status.BackendState != ipn.Running.String() {
		return nil
	}
	var names []string
	addrs := append([]netip.Addr(nil), status.TailscaleIPs...)
	var subnets []netip.Prefix
	shortNames := map[string]int{}
	localSuffix := tailscaleMagicDNSSuffix(status)
	addNodeName := func(raw string) {
		name := tailnet.NormalizeName(raw)
		if name == "" {
			return
		}
		names = append(names, name)
		if short, suffix, ok := strings.Cut(name, "."); ok && short != "" && suffix != "" && suffix == localSuffix {
			shortNames[short]++
		}
	}
	for _, peer := range status.Peer {
		addrs = append(addrs, peer.TailscaleIPs...)
		if acceptRoutes && peer.PrimaryRoutes != nil {
			subnets = append(subnets, peer.PrimaryRoutes.AsSlice()...)
		}
		addNodeName(peer.DNSName)
	}
	if status.Self != nil {
		addNodeName(status.Self.DNSName)
	}
	for _, rec := range dns.ExtraRecords {
		if rec.Type != "" && rec.Type != "A" && rec.Type != "AAAA" {
			continue
		}
		name := tailnet.NormalizeName(rec.Name)
		names = append(names, name)
		if short, domain, ok := strings.Cut(name, "."); ok && short != "" && domain != "" && domain == localSuffix {
			if shortNames[short] == 0 {
				shortNames[short] = 1
			}
		}
	}
	for short, count := range shortNames {
		if count == 1 && shortNamesEnabled {
			names = append(names, short)
		}
	}
	var suffixes []string
	for suffix := range dns.Routes {
		if name := tailnet.NormalizeName(suffix); name != "" {
			suffixes = append(suffixes, name)
		}
	}
	if suffix := tailscaleMagicDNSSuffix(status); strings.HasSuffix(suffix, ".ts.net") {
		suffixes = append(suffixes, suffix)
	}
	return tailnet.NewRoutes(suffixes, names, addrs, subnets)
}

func (s *tailscaleSession) statusFrom(status *ipnstate.Status, observed time.Time) *TailscaleStatus {
	index := s.trackPeers(status, observed)
	result := &TailscaleStatus{
		AcceptRoutes:   s.option.AcceptRoutes != nil && *s.option.AcceptRoutes,
		State:          status.BackendState,
		AuthURL:        status.AuthURL,
		MagicDNSSuffix: tailscaleMagicDNSSuffix(status),
		Health:         status.Health,
		Peers:          []TailscaleDevice{},
	}
	if status.CurrentTailnet != nil {
		result.Tailnet = status.CurrentTailnet.Name
	}
	if status.Self != nil {
		self := tailscaleDeviceFrom(status.Self)
		self.Addresses = tailscaleAddresses(status.TailscaleIPs)
		result.Self = &self
		result.KeyExpired = status.Self.Expired
	}
	for _, peer := range status.Peer {
		device := tailscaleDeviceFrom(peer)
		if tracked := index.lookup(peer); tracked != nil {
			device.Ticket = tracked.ticket
			device.LastTCP = tracked.lastTCP.Load()
		}
		result.Peers = append(result.Peers, device)
	}
	sort.Slice(result.Peers, func(i, j int) bool {
		if result.Peers[i].Online != result.Peers[j].Online {
			return result.Peers[i].Online
		}
		return result.Peers[i].Name < result.Peers[j].Name
	})
	return result
}

func tailscaleDeviceFrom(peer *ipnstate.PeerStatus) TailscaleDevice {
	device := TailscaleDevice{
		Rx: peer.RxBytes, Tx: peer.TxBytes,
		Expired:        peer.Expired,
		PeerRelay:      peer.PeerRelay != "",
		Name:           tailnet.NormalizeName(peer.DNSName),
		HostName:       peer.HostName,
		OS:             peer.OS,
		Addresses:      tailscaleAddresses(peer.TailscaleIPs),
		Online:         peer.Online,
		Direct:         peer.CurAddr != "" && peer.PeerRelay == "",
		Relay:          peer.Relay,
		ExitNodeOption: peer.ExitNodeOption,
		ExitNode:       peer.ExitNode,
	}
	if !peer.LastHandshake.IsZero() {
		device.LastHandshake = peer.LastHandshake.UnixMilli()
	}
	if peer.PrimaryRoutes != nil {
		for _, route := range peer.PrimaryRoutes.AsSlice() {
			if route.IsValid() && route.Bits() > 0 {
				device.PrimaryRoutes = append(device.PrimaryRoutes, route.Masked().String())
			}
		}
	}
	return device
}

func tailscaleAddresses(addrs []netip.Addr) []string {
	result := make([]string, 0, len(addrs))
	for _, addr := range addrs {
		result = append(result, addr.String())
	}
	return result
}

// tailscaleSessionKey covers every option that shapes the tsnet server, so
// outbounds that would build different servers never share one.
func tailscaleSessionKey(option TailscaleOption) string {
	var hostNode string
	if option.usesHostDialer() {
		hostNode = option.Name
	}
	key, _ := json.Marshal(struct {
		Hostname               string
		AuthKey                string
		ControlURL             string
		Ephemeral              bool
		ListenPort             int
		DERPOnly               bool
		MagicDNSShortName      *bool
		DNSServers             []string
		UnderlyingProxy        string
		AllowOtherInterface    bool
		AcceptRoutes           *bool
		ExitNode               string
		ExitNodeAllowLANAccess *bool
		TFO                    bool
		MPTCP                  bool
		Interface              string
		BindInterface          string
		RoutingMark            int
		IPVersion              C.DNSPrefer
		DialerProxy            string
		HostDialerNode         string
	}{
		option.Hostname,
		option.AuthKey,
		option.ControlURL,
		option.Ephemeral,
		option.ListenPort, option.DERPOnly, option.MagicDNSShortName,
		option.DNSServers, option.UnderlyingProxy, option.AllowOtherInterface,
		option.AcceptRoutes,
		option.ExitNode,
		option.ExitNodeAllowLANAccess,
		option.TFO,
		option.MPTCP,
		option.Interface,
		option.BindInterface,
		option.RoutingMark,
		option.IPVersion,
		option.DialerProxy,
		hostNode,
	})
	return string(key)
}

func NotifyTailscaleNetworkChange() {
	InvalidateTailscalePassthrough()
	p := tailscaleSessions
	p.mu.Lock()
	active := make([]*tailscaleSession, 0, len(p.byDir))
	for _, s := range p.byDir {
		active = append(active, s)
	}
	p.mu.Unlock()
	for _, s := range active {
		s.mu.Lock()
		if s.serverRunning && !s.isClosed() {
			sys := s.server.Sys()
			if monitor, ok := sys.NetMon.GetOK(); ok {
				monitor.InjectEvent()
			}
			if conn, ok := sys.MagicSock.GetOK(); ok {
				conn.MobileLinkChanged()
			}
		}
		s.mu.Unlock()
	}
}
