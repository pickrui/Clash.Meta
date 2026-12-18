//go:build with_gvisor && !no_tailscale

package outbound

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/mihomo/component/ca"
	"github.com/metacubex/mihomo/component/dialer"
	"github.com/metacubex/mihomo/component/iface"
	"github.com/metacubex/mihomo/component/iface/anet"
	"github.com/metacubex/mihomo/component/resolver"
	"github.com/metacubex/mihomo/component/tailnet"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/dns"
	"github.com/metacubex/mihomo/log"

	ts "github.com/metacubex/tailscale"
	"github.com/metacubex/tailscale/envknob"
	"github.com/metacubex/tailscale/hostinfo"
	"github.com/metacubex/tailscale/ipn"
	"github.com/metacubex/tailscale/ipn/ipnstate"
	"github.com/metacubex/tailscale/net/netmon"
	"github.com/metacubex/tailscale/tailcfg"
	"github.com/metacubex/tailscale/tsnet"
	D "github.com/miekg/dns"
	"github.com/samber/lo"
)

type Tailscale struct {
	*Base
	dnsResolver  *dns.Resolver
	dnsTransport tailscaleDNSTransport
	option       TailscaleOption
	sessionKey   string
	seq          uint64
	ctx          context.Context
	cancel       context.CancelFunc

	mu      sync.Mutex
	session *tailscaleSession
	closed  bool
	// unregister removes the routes and DNS client published for session.
	unregister func()
}

type TailscaleOption struct {
	BasicOption
	Name                string   `proxy:"name"`
	Hostname            string   `proxy:"hostname,omitempty"`
	AuthKey             string   `proxy:"auth-key,omitempty"`
	ControlURL          string   `proxy:"control-url,omitempty"`
	StateDir            string   `proxy:"state-dir,omitempty"`
	Ephemeral           bool     `proxy:"ephemeral,omitempty"`
	ListenPort          int      `proxy:"listen-port,omitempty"`
	DERPOnly            bool     `proxy:"derp-only,omitempty"`
	MagicDNSShortName   *bool    `proxy:"magic-dns-short-name,omitempty"`
	DNSServers          []string `proxy:"dns-server,omitempty"`
	UnderlyingProxy     string   `proxy:"underlying-proxy,omitempty"`
	BindInterface       string   `proxy:"interface,omitempty"`
	AllowOtherInterface bool     `proxy:"allow-other-interface,omitempty"`
	UDP                 bool     `proxy:"udp,omitempty"`

	AcceptRoutes           *bool  `proxy:"accept-routes,omitempty"`
	ExitNode               string `proxy:"exit-node,omitempty"`
	ProbeURL               string `proxy:"test-url,omitempty"`
	ExitNodeAllowLANAccess *bool  `proxy:"exit-node-allow-lan-access,omitempty"`
}

func init() {
	hostinfo.RegisterHostinfoNewHook(func(hi *tailcfg.Hostinfo) {
		versionDotTxt := strings.TrimSpace(ts.VersionDotTxt)
		hi.IPNVersion = fmt.Sprintf("%s-%s-%s", versionDotTxt, C.MihomoName, C.Version)
	})
	envknob.SetNoLogsNoSupport()
	if runtime.GOOS == "android" { // Android SDK 30 no longer permits Go's net.Interfaces to work (Issue 2293)
		netmon.RegisterInterfaceGetter(func() (nif []netmon.Interface, err error) {
			log.Debugln("[Tailscale] InterfaceGetter: start, IsForceAnet: %v", anet.IsForceAnet())
			ifaces, err := anet.Interfaces()
			if err != nil {
				log.Warnln("[Tailscale] anet.Interfaces failed: %v", err)
				return nil, err
			}
			for _, iff := range ifaces {
				addrs, err := anet.InterfaceAddrsByInterface(&iff)
				if err != nil {
					log.Warnln("[Tailscale] anet.InterfaceAddrsByInterface(%v) failed: %v", iff.Name, err)
					continue
				}
				nif = append(nif, netmon.Interface{
					Interface: &net.Interface{
						Index:        iff.Index,
						MTU:          iff.MTU,
						Name:         iff.Name,
						HardwareAddr: iff.HardwareAddr,
						Flags:        iff.Flags,
					},
					AltAddrs: addrs,
				})
			}

			log.Debugln("[Tailscale] InterfaceGetter: %v", lo.Map(nif, func(item netmon.Interface, index int) string {
				var addrs any
				addrs, err := item.Addrs()
				if err != nil {
					addrs = err
				}
				return fmt.Sprintf("{Name: %s, Addrs: %v, IsUp: %v, IsLoopback: %v}", item.Name, addrs, item.IsUp(), item.IsLoopback())
			}))
			return
		})
	}
}

// HostTailscaleDialer is installed by a host whose live provider table lives outside the Go tunnel.
var HostTailscaleDialer func(node, proxy, bind string, allowOther bool) C.Dialer

func (o *TailscaleOption) usesHostDialer() bool {
	return o.DialerForAPI == nil && o.DialerProxy != "" && HostTailscaleDialer != nil
}

func (o *TailscaleOption) NewDialer(opts []dialer.Option) C.Dialer {
	if o.usesHostDialer() {
		return HostTailscaleDialer(o.Name, o.DialerProxy, o.Interface, o.AllowOtherInterface)
	}
	return o.BasicOption.NewDialer(opts)
}

func NewTailscale(option TailscaleOption) (*Tailscale, error) {
	if option.BindInterface != "" {
		if option.Interface != "" && option.BindInterface != option.Interface {
			return nil, errors.New("conflicting tailscale interfaces")
		}
		option.Interface = option.BindInterface
	}
	if option.ListenPort < 0 || option.ListenPort > 65535 {
		return nil, errors.New("invalid tailscale listen-port")
	}
	if via := strings.TrimSpace(option.UnderlyingProxy); option.UnderlyingProxy != "" {
		if via == "" || via == option.Name || option.DialerProxy != "" {
			return nil, errors.New("invalid or conflicting tailscale upstream")
		}
		option.UnderlyingProxy = via
		if via != "DIRECT" {
			option.DialerProxy = via
			option.DERPOnly = true
		}
	}
	var servers []string
	for _, v := range option.DNSServers {
		v = strings.TrimSpace(v)
		if strings.EqualFold(v, "system") {
			continue
		}
		addr, err := netip.ParseAddr(v)
		var port uint16
		if err != nil {
			pair, e := netip.ParseAddrPort(v)
			if e != nil || pair.Port() == 0 {
				return nil, errors.New("invalid tailscale dns-server")
			}
			addr, port = pair.Addr(), pair.Port()
		}
		addr = addr.Unmap()
		if addr.Zone() != "" || !addr.IsGlobalUnicast() {
			return nil, errors.New("invalid tailscale dns-server")
		}
		server := addr.String()
		if port != 0 {
			server = netip.AddrPortFrom(addr, port).String()
		}
		servers = append(servers, server)
	}
	option.DNSServers = servers
	option.ExitNode = strings.TrimSpace(option.ExitNode)
	if strings.EqualFold(option.ExitNode, "none") {
		option.ExitNode = ""
	}
	if option.StateDir == "" {
		option.StateDir = "tailscale"
	}
	stateDir, err := resolveTailscaleStateDir(option.StateDir)
	if err != nil {
		return nil, err
	}
	option.StateDir = stateDir

	addr := option.ControlURL
	if addr == "" {
		addr = "tailscale"
	}
	ctx, cancel := context.WithCancel(context.Background())
	outbound := &Tailscale{
		Base: NewBase(BaseOption{
			Name:         option.Name,
			Addr:         addr,
			Type:         C.Tailscale,
			ProviderName: option.ProviderName,
			UDP:          option.UDP,
			Interface:    option.Interface,
			RoutingMark:  option.RoutingMark,
			Prefer:       option.IPVersion,
		}),
		option:     option,
		sessionKey: tailscaleSessionKey(option),
		seq:        tailscaleOutboundSeq.Add(1),
		ctx:        ctx,
		cancel:     cancel,
	}
	options := outbound.DialOptions()
	if option.Interface != "" && option.DialerProxy == "" && option.DialerForAPI == nil {
		options = append(options, dialer.WithFallbackBind(true))
	}
	outbound.dialer = option.NewDialer(options)
	outbound.dnsTransport = tailscaleDNSTransport{tailscale: outbound}
	outbound.dnsResolver = dns.NewResolverFromClient(outbound.dnsTransport)
	return outbound, nil
}

func tailnetLogMessage(format string, args ...any) string {
	msg := fmt.Sprintf(format, args...)
	lower := strings.ToLower(msg)
	if strings.Contains(lower, "://") || strings.Contains(lower, "tskey-") || strings.Contains(lower, "authurl") {
		return ""
	}
	return msg
}

// serverFactory must not capture the outbound: a pooled session outlives the
// config that created it, and the outbound's finalizer releases the session.
func (t *Tailscale) serverFactory() func(authKey string) *tsnet.Server {
	option := t.option
	if option.ControlURL == "" {
		option.ControlURL = ipn.DefaultControlURL
	}
	sessionKey := t.sessionKey
	systemDialer := t.dialer
	physical := option.Interface != "" && option.DialerProxy == "" && option.DialerForAPI == nil
	var localEndpoint func(netip.Addr) bool
	if option.Interface != "" && !option.DERPOnly {
		localEndpoint = func(ip netip.Addr) bool {
			itf, err := iface.ResolveInterface(option.Interface)
			if err != nil || itf.Flags&net.FlagUp == 0 {
				return option.AllowOtherInterface
			}
			return tailnetLocalAddress(itf, ip)
		}
	}
	if physical {
		systemDialer = &tailnetInterfaceDialer{Dialer: systemDialer, name: option.Interface, allowOther: option.AllowOtherInterface,
			fallback: dialer.NewDialer(append(t.DialOptions(), dialer.WithInterface(""))...)}
	}
	return func(authKey string) *tsnet.Server {
		if authKey == "" {
			authKey = option.AuthKey
		}
		controlOption := option
		if option.BindInterface != "" && option.DialerProxy == "" {
			controlOption.Interface = ""
		}
		if option.UnderlyingProxy != "" {
			controlOption.DialerProxy = ""
			controlOption.Interface = ""
			controlOption.RoutingMark = 0
		}
		control := newTailscaleControlRoute(controlOption, systemDialer)
		control.dir, control.sessionKey = option.StateDir, sessionKey
		return &tsnet.Server{
			Dir:                  option.StateDir,
			Hostname:             option.Hostname,
			AuthKey:              authKey,
			ControlURL:           option.ControlURL,
			Ephemeral:            option.Ephemeral,
			Port:                 uint16(option.ListenPort),
			DERPOnly:             option.DERPOnly,
			RestrictIngress:      true,
			LocalEndpointAllowed: localEndpoint,
			TailnetResolvers:     option.DNSServers,
			SystemDialer:         systemDialer.DialContext,
			ControlDialer:        control.DialContext,
			SystemPacketListener: func(ctx context.Context, network, address string) (net.PacketConn, error) {
				log.Debugln("[Tailscale](%s) SystemPacketListener: start listen %s %s", option.Name, network, address)
				pc, err := systemDialer.ListenPacket(ctx, network, address, netip.AddrPort{})
				log.Debugln("[Tailscale](%s) SystemPacketListener: finish listen %s %s, err: %v", option.Name, network, address, err)
				return pc, err
			},
			ExtraRootCAs: ca.GetCertPool(),
			LookupHook: func(ctx context.Context, host string) ([]netip.Addr, error) {
				log.Debugln("[Tailscale](%s) LookupHook: start lookup %s", option.Name, host)
				var ips []netip.Addr
				var err error
				if option.UnderlyingProxy != "" && strings.EqualFold(strings.TrimSuffix(host, "."), control.host) {
					ips, err = resolver.LookupIPWithResolver(ctx, host, resolver.ProxyServerHostResolver.Load())
				} else if named, ok := systemDialer.(interface {
					LookupTailnetHost(context.Context, string) ([]netip.Addr, error)
				}); ok {
					ips, err = named.LookupTailnetHost(ctx, host)
				} else {
					ips, err = resolver.LookupIPWithResolver(ctx, host, resolver.ProxyServerHostResolver.Load())
				}
				log.Debugln("[Tailscale](%s) LookupHook: finish lookup %s, ips: %v, err: %v", option.Name, host, ips, err)
				return ips, err
			},
			UserLogf: func(format string, args ...any) {
				if msg := tailnetLogMessage(format, args...); msg != "" {
					log.Infoln("[Tailscale](%s) %s", option.Name, msg)
				}
			},
			Logf: func(format string, args ...any) {
				if msg := tailnetLogMessage(format, args...); msg != "" {
					log.Debugln("[Tailscale](%s) %s", option.Name, msg)
				}
			},
		}
	}
}

// acquireSession returns the session serving this outbound. The routes and
// the tailscale:// DNS client are published only then, so an outbound parsed
// just to validate a config never replaces the running one's. authKey applies
// only if this call creates the session.
func (t *Tailscale) acquireSession(authKey string) (*tailscaleSession, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return nil, errTailscaleClosed
	}
	if session := t.session; session != nil {
		if !session.isClosed() {
			return session, nil
		}
		if err := session.closeError(); !errors.Is(err, errTailscaleRetired) {
			return nil, err
		}
		t.releaseLocked()
	}
	option := t.option
	key := t.sessionKey
	newServer := t.serverFactory()
	session, err := tailscaleSessions.acquire(option.StateDir, key, t.seq, func() *tailscaleSession {
		return newTailscaleSession(option, key, authKey, newServer)
	})
	if err != nil {
		return nil, err
	}
	t.session = session
	unregisterRoutes := tailnet.Register(t.Name(), session)
	unregisterDNS := dns.RegisterTailscaleDnsClient(t.Name(), t.dnsTransport)
	t.unregister = func() {
		unregisterRoutes()
		unregisterDNS()
	}
	return session, nil
}

func (t *Tailscale) releaseLocked() {
	if t.session == nil {
		return
	}
	_ = t.session.revoke(t.seq)
	t.unregister()
	tailscaleSessions.release(t.session)
	t.session = nil
	t.unregister = nil
}

// releaseFailedStart lets an explicit start replace a session that could not
// start. Traffic keeps reporting the failure, as upstream keeps it for the
// outbound's lifetime: a failed tsnet start does not release everything it
// created, so a lasting failure is not retried for every connection.
func (t *Tailscale) releaseFailedStart() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.session != nil && t.session.isClosed() && errors.As(t.session.closeError(), new(tailscaleStartError)) {
		t.releaseLocked()
	}
}

// currentSession returns the live session serving this outbound without
// starting one.
func (t *Tailscale) currentSession() *tailscaleSession {
	t.mu.Lock()
	session := t.session
	t.mu.Unlock()
	if session != nil && !session.isClosed() {
		return session
	}
	if current := tailscaleSessions.peek(t.option.StateDir, t.sessionKey); current != nil {
		return current
	}
	return session
}

// sessionRunning reports a started session serving this outbound, or one a
// replaced outbound left in the pool.
func (t *Tailscale) sessionRunning() bool {
	session := t.currentSession()
	return session != nil && !session.isClosed() && session.isStarted()
}

// startsUnattended reports a network that can come up without the user: one
// that is signed in or has an auth key.
func (t *Tailscale) startsUnattended() bool {
	return t.option.AuthKey != "" || tailscaleSignedIn(t.option.StateDir)
}

// needsLogin reports that serving traffic would start a session the user must
// sign in to. A session that ended for good keeps reporting its own error.
func (t *Tailscale) needsLogin() bool {
	t.mu.Lock()
	closed, own := t.closed, t.session
	t.mu.Unlock()
	if closed || (own != nil && own.isClosed() && !errors.Is(own.closeError(), errTailscaleRetired)) {
		return false
	}
	return !t.sessionRunning() && !t.startsUnattended()
}

func (t *Tailscale) ensureStarted(ctx context.Context) (*tailscaleSession, error) {
	// Traffic, health checks and DNS never begin a login; only Login does.
	if t.needsLogin() {
		return nil, errTailscaleNeedsLogin
	}
	session, err := t.acquireSession("")
	if err != nil {
		return nil, err
	}
	if _, err = session.start(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(t.ctx, cancel)
	defer stop()
	if err = session.waitBackendInitialized(ctx); err != nil {
		if t.ctx.Err() != nil {
			return nil, errTailscaleClosed
		}
		return nil, err
	}
	return session, nil
}

// Warm starts a network that can come up without the user, retrying one that
// could not start, and takes over a session a replaced outbound left running,
// such as a login in progress. Any other network waits for Login, so a config
// apply never requests a login page.
func (t *Tailscale) Warm() {
	if t.startsUnattended() {
		t.releaseFailedStart()
	} else if !t.sessionRunning() {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(t.ctx, 30*time.Second)
		defer cancel()
		if _, err := t.ensureStarted(ctx); err != nil && t.ctx.Err() == nil {
			log.Warnln("[Tailscale](%s) start failed: %v", t.Name(), err)
		}
	}()
}

// Login asks control to authorize this device, with authKey when given and
// interactively otherwise; the login page then appears in Status as AuthURL.
func (t *Tailscale) Login(ctx context.Context, authKey string) error {
	t.releaseFailedStart()
	session, err := t.acquireSession(authKey)
	if err != nil {
		return err
	}
	startedNow, err := session.start()
	if err != nil {
		return err
	}
	if err = session.waitBackendInitialized(ctx); err != nil {
		return err
	}
	if startedNow {
		// tsnet begins the login itself, with the key or interactively.
		return nil
	}
	lc, err := session.server.LocalClient()
	if err != nil {
		return err
	}
	status, err := lc.StatusWithoutPeers(ctx)
	if err != nil {
		return err
	}
	switch status.BackendState {
	case ipn.Running.String(), ipn.Starting.String():
		return nil
	case ipn.Stopped.String():
		_, err = lc.EditPrefs(ctx, &ipn.MaskedPrefs{
			Prefs:          ipn.Prefs{WantRunning: true},
			WantRunningSet: true,
		})
		return err
	}
	if authKey == "" && status.AuthURL != "" {
		return nil
	}
	// A key only reaches control when a control client starts, and asking a
	// running backend for another interactive login registers a second node
	// key. A fresh session starts exactly one login either way.
	tailscaleSessions.retire(session)
	session, err = t.acquireSession(authKey)
	if err != nil {
		return err
	}
	if session.authKey != authKey {
		return errors.New("tailscale login is already in progress, try again")
	}
	_, err = session.start()
	return err
}

// Logout signs this device out. The session is then retired, because a
// logout resets the control URL and hostname a fresh session restores.
func (t *Tailscale) Logout(ctx context.Context) error {
	session := t.currentSession()
	if session == nil || session.isClosed() || !session.isStarted() {
		return errTailscaleNotRunning
	}
	lc, err := session.server.LocalClient()
	if err != nil {
		return err
	}
	_ = session.revoke(0)
	if err = lc.Logout(ctx); err != nil {
		return err
	}
	tailscaleSessions.retire(session)
	return nil
}

// Status reports the session without starting it.
func (t *Tailscale) Status(ctx context.Context) (*TailscaleStatus, error) {
	session := t.currentSession()
	if session == nil || (session.isClosed() && errors.Is(session.closeError(), errTailscaleRetired)) || !session.isStarted() {
		return &TailscaleStatus{State: TailscaleIdle, Peers: []TailscaleDevice{}}, nil
	}
	if session.isClosed() {
		return &TailscaleStatus{State: TailscaleIdle, Error: session.closeError().Error(), Peers: []TailscaleDevice{}}, nil
	}
	lc, err := session.server.LocalClient()
	if err != nil {
		return nil, err
	}
	observed := time.Now()
	status, err := lc.Status(ctx)
	if err != nil {
		return nil, err
	}
	result := session.statusFrom(status, observed)
	session.accessStatus(t.seq, result)
	return result, nil
}

// HasExitNode reports whether Internet traffic sent to this outbound has a
// configured way out of the tailnet.
func (t *Tailscale) HasExitNode() bool {
	return t.option.ExitNode != ""
}

func (t *Tailscale) DelayTestURL() string { return strings.TrimSpace(t.option.ProbeURL) }

// PingPeers needs no Internet egress. Only use the home relay when no peer is eligible.
func (t *Tailscale) PingPeers(ctx context.Context) (time.Duration, error) {
	session, err := t.ensureStarted(ctx)
	if err != nil {
		return 0, err
	}
	lc, err := session.server.LocalClient()
	if err != nil {
		return 0, err
	}
	status, err := lc.Status(ctx)
	if err != nil {
		return 0, err
	}
	if status.BackendState != ipn.Running.String() {
		return 0, fmt.Errorf("tailscale is %s", status.BackendState)
	}
	var candidates []*ipnstate.PeerStatus
	for _, peer := range status.Peer {
		if peer != nil && peer.Online && !peer.Expired && !peer.ShareeNode && len(peer.TailscaleIPs) > 0 {
			candidates = append(candidates, peer)
		}
	}
	if len(candidates) == 0 {
		return session.server.Sys().MagicSock.Get().PingHomeDERP(ctx)
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		return candidates[i].CurAddr != "" && candidates[j].CurAddr == ""
	})
	if len(candidates) > 3 {
		candidates = candidates[:3]
	}
	pingCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	type pingResult struct {
		latency time.Duration
		err     error
	}
	results := make(chan pingResult, len(candidates))
	for _, peer := range candidates {
		go func(addr netip.Addr) {
			result, err := lc.Ping(pingCtx, addr, tailcfg.PingDisco)
			switch {
			case err != nil:
				results <- pingResult{err: err}
			case result.Err != "":
				results <- pingResult{err: errors.New(result.Err)}
			default:
				results <- pingResult{latency: time.Duration(result.LatencySeconds * float64(time.Second))}
			}
		}(peer.TailscaleIPs[0])
	}
	var lastErr error
	for range candidates {
		result := <-results
		if result.err == nil {
			return result.latency, nil
		}
		lastErr = result.err
	}
	return 0, lastErr
}

func buildTailscaleMaskedPrefs(option TailscaleOption) *ipn.MaskedPrefs {
	// The state directory retains preferences across server replacements.
	mp := &ipn.MaskedPrefs{
		ShieldsUpSet: true, AdvertiseRoutesSet: true,
		ExitNodeIDSet:             true,
		ExitNodeIPSet:             true,
		AutoExitNodeSet:           true,
		ExitNodeAllowLANAccessSet: true,
	}
	mp.ShieldsUp = true
	if option.AcceptRoutes != nil {
		mp.RouteAll = *option.AcceptRoutes
		mp.RouteAllSet = true
	}
	if autoExitNode, ok := ipn.ParseAutoExitNodeString(option.ExitNode); ok {
		mp.AutoExitNode = autoExitNode
	}
	if option.ExitNodeAllowLANAccess != nil && !tailscaleExitNodeNeedsStatus(option) {
		mp.ExitNodeAllowLANAccess = *option.ExitNodeAllowLANAccess
	}
	return mp
}

func tailscaleExitNodeNeedsStatus(option TailscaleOption) bool {
	if option.ExitNode == "" {
		return false
	}
	_, ok := ipn.ParseAutoExitNodeString(option.ExitNode)
	return !ok
}

func (t *Tailscale) DialContext(ctx context.Context, metadata *C.Metadata) (_ C.Conn, err error) {
	session, err := t.ensureStarted(ctx)
	if err != nil {
		return nil, err
	}
	netStack, err := session.server.Netstack(ctx)
	if err != nil {
		return nil, err
	}
	v4, v6 := session.server.TailscaleIPs()
	options := t.DialOptions()
	options = append(options, dialer.WithResolver(t.dnsResolver))
	options = append(options, dialer.WithNetDialer(dialer.NetDialerFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
		dst, err := netip.ParseAddrPort(address) // the dialer will resolve the domain to ip
		if err != nil {
			return nil, err
		}
		src := v4
		if dst.Addr().Is6() {
			src = v6
		}
		tcpConn, err := netStack.DialContextTCPWithBind(ctx, src, dst)
		if err != nil {
			return nil, err
		}
		return tcpConn, nil
	})))
	address := metadata.RemoteAddress()
	if addr, ok := t.routedAddr(ctx, metadata); ok {
		address = netip.AddrPortFrom(addr, metadata.DstPort).String()
	}
	peers := session.peersForDial(ctx)
	var conn net.Conn
	conn, err = dialer.NewDialer(options...).DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, err
	}
	if conn == nil {
		return nil, errors.New("conn is nil")
	}
	if peers != nil {
		if addr, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
			peers.connected(addr.AddrPort().Addr().Unmap())
		}
	}
	return NewConn(conn, t), nil
}

func (t *Tailscale) ListenPacketContext(ctx context.Context, metadata *C.Metadata) (_ C.PacketConn, err error) {
	session, err := t.ensureStarted(ctx)
	if err != nil {
		return nil, err
	}
	if err = t.ResolveUDP(ctx, metadata); err != nil {
		return nil, err
	}
	v4, v6 := session.server.TailscaleIPs()
	src := v4
	if metadata.DstIP.Is6() {
		src = v6
	}
	port := metadata.SrcPort
	var pc net.PacketConn
	if port != 0 && port == metadata.DstPort && port != 53 && port != 46152 && !isTailscaleListener(port) {
		pc, err = session.server.ListenPacket("udp", netip.AddrPortFrom(src, port).String())
	}
	if pc == nil || err != nil {
		pc, err = session.server.ListenPacket("udp", netip.AddrPortFrom(src, 0).String())
	}
	if err != nil {
		return nil, err
	}
	if pc == nil {
		return nil, errors.New("packetConn is nil")
	}
	return NewPacketConn(pc, t), nil
}

// Tailnet DNS answers public names only through an exit node or a global
// nameserver, so a public name pointing into the tailnet may be unknown to
// it. Such a host is reached at the address the rules resolved, or, without
// an exit node, at DIRECT's answer when tailnet DNS has none.
func (t *Tailscale) routedAddr(ctx context.Context, metadata *C.Metadata) (netip.Addr, bool) {
	routes := tailnet.Lookup(t.Name())
	if metadata.Host == "" || routes == nil || routes.MatchHost(metadata.Host) {
		return netip.Addr{}, false
	}
	if routes.Contains(metadata.DstIP) {
		return metadata.DstIP, true
	}
	if t.HasExitNode() || !strings.Contains(strings.TrimSuffix(metadata.Host, "."), ".") {
		return netip.Addr{}, false
	}
	if _, err := resolveIPWithResolver(ctx, metadata.Host, t.prefer, t.dnsResolver); err == nil {
		return netip.Addr{}, false
	}
	addrs, err := resolver.LookupIPWithResolver(ctx, metadata.Host, resolver.DirectHostResolver.Load())
	if err != nil {
		return netip.Addr{}, false
	}
	for _, addr := range addrs {
		if routes.Contains(addr) {
			return addr.Unmap(), true
		}
	}
	return netip.Addr{}, false
}

func (t *Tailscale) ResolveUDP(ctx context.Context, metadata *C.Metadata) error {
	if addr, ok := t.routedAddr(ctx, metadata); ok {
		metadata.DstIP = addr
		return nil
	}
	if metadata.Host != "" {
		ip, err := resolveIPWithResolver(ctx, metadata.Host, t.prefer, t.dnsResolver)
		if err != nil {
			return fmt.Errorf("can't resolve ip: %w", err)
		}
		metadata.DstIP = ip
	}
	return nil
}

type tailscaleDNSTransport struct {
	tailscale *Tailscale
}

func (t tailscaleDNSTransport) Address() string {
	return "tailscale://" + t.tailscale.Name()
}

func (t tailscaleDNSTransport) ResetConnection() {}

func (t tailscaleDNSTransport) ExchangeContext(ctx context.Context, msg *D.Msg) (*D.Msg, error) {
	if len(msg.Question) == 0 {
		return nil, errors.New("should have one question at least")
	}
	session, err := t.tailscale.ensureStarted(ctx)
	if err != nil {
		return nil, err
	}
	q := msg.Question[0]
	qtypeName, ok := D.TypeToString[q.Qtype]
	if !ok {
		return nil, fmt.Errorf("unsupported query type: %d", q.Qtype)
	}
	lc, err := session.server.LocalClient()
	if err != nil {
		return nil, err
	}
	name := q.Name
	if short := tailnet.NormalizeName(name); !strings.Contains(short, ".") {
		routes := session.Routes()
		if routes == nil || !routes.MatchHost(short) {
			return nil, errors.New("unknown tailnet short name")
		}
		status, err := lc.StatusWithoutPeers(ctx)
		if err != nil {
			return nil, err
		}
		suffix := tailscaleMagicDNSSuffix(status)
		if suffix == "" {
			return nil, errors.New("missing tailnet suffix")
		}
		name = short + "." + suffix + "."
	}
	response, _, err := lc.QueryDNS(ctx, name, qtypeName)
	if err != nil {
		return nil, err
	}
	var responseMsg D.Msg
	if err = responseMsg.Unpack(response); err != nil {
		return nil, err
	}
	responseMsg.Id = msg.Id
	if q.Name != name {
		responseMsg.Question = msg.Question
		for _, rr := range responseMsg.Answer {
			if strings.EqualFold(rr.Header().Name, name) {
				rr.Header().Name = q.Name
			}
		}
	}
	return &responseMsg, nil
}

func (t *Tailscale) ProxyInfo() C.ProxyInfo {
	info := t.Base.ProxyInfo()
	info.DialerProxy = t.option.DialerProxy
	return info
}

func (t *Tailscale) IsL3Protocol(metadata *C.Metadata) bool {
	return true
}

// Close releases the pooled session; it stops only when no newer outbound
// picks it up within the linger period.
func (t *Tailscale) Close() error {
	t.cancel()
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.closed {
		t.closed = true
		t.releaseLocked()
	}
	return nil
}

func tailnetLocalAddress(itf *iface.Interface, ip netip.Addr) bool {
	for _, addr := range itf.Addresses {
		if addr.Addr().Unmap() == ip.Unmap() {
			return true
		}
	}
	return false
}

type tailnetInterfaceDialer struct {
	C.Dialer
	name       string
	allowOther bool
	fallback   C.Dialer
}

func (d *tailnetInterfaceDialer) path() (C.Dialer, error) {
	itf, err := iface.ResolveInterface(d.name)
	if err == nil && itf.Flags&net.FlagUp != 0 && dialer.DefaultSocketHook == nil {
		return d.Dialer, nil
	}
	if d.allowOther {
		return d.fallback, nil
	}
	return nil, iface.ErrIfaceNotFound
}

func (d *tailnetInterfaceDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	via, err := d.path()
	if err != nil {
		return nil, err
	}
	return via.DialContext(ctx, network, address)
}

func (d *tailnetInterfaceDialer) ListenPacket(ctx context.Context, network, address string, peer netip.AddrPort) (net.PacketConn, error) {
	via, err := d.path()
	if err != nil {
		return nil, err
	}
	return via.ListenPacket(ctx, network, address, peer)
}
