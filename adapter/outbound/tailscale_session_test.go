//go:build with_gvisor && !no_tailscale

package outbound

import (
	"context"
	"encoding/json"
	"github.com/metacubex/tailscale/derp/derphttp"
	"github.com/metacubex/tailscale/net/netmon"
	"github.com/metacubex/tailscale/net/tsdial"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/iface"
	"github.com/metacubex/mihomo/component/resolver"
	"github.com/metacubex/mihomo/component/tailnet"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/tailscale/ipn"
	"github.com/metacubex/tailscale/ipn/ipnstate"
	"github.com/metacubex/tailscale/tailcfg"
	"github.com/metacubex/tailscale/types/key"
	"github.com/metacubex/tailscale/types/views"
	"github.com/stretchr/testify/require"
)

func testSessionFactory(dir, key string) func() *tailscaleSession {
	return func() *tailscaleSession {
		return newTailscaleSession(TailscaleOption{StateDir: dir}, key, "", nil)
	}
}

func TestTailscaleSessionPoolSharesMatchingSession(t *testing.T) {
	pool := newTailscaleSessionPool()
	first, err := pool.acquire("/state/a", "key", 1, testSessionFactory("/state/a", "key"))
	require.NoError(t, err)
	second, err := pool.acquire("/state/a", "key", 2, testSessionFactory("/state/a", "key"))
	require.NoError(t, err)
	require.Same(t, first, second)
	require.Same(t, first, pool.peek("/state/a", "key"))
	require.Nil(t, pool.peek("/state/a", "other"))
}

func TestTailscaleSessionPoolLetsOnlyNewerOutboundsReplace(t *testing.T) {
	pool := newTailscaleSessionPool()
	current, err := pool.acquire("/state/a", "current", 5, testSessionFactory("/state/a", "current"))
	require.NoError(t, err)

	// An outbound parsed earlier, such as one an old config still holds,
	// cannot take the directory back.
	_, err = pool.acquire("/state/a", "stale", 4, testSessionFactory("/state/a", "stale"))
	require.ErrorIs(t, err, errTailscaleSuperseded)
	require.False(t, current.isClosed())

	replacement, err := pool.acquire("/state/a", "changed", 6, testSessionFactory("/state/a", "changed"))
	require.NoError(t, err)
	require.Equal(t, (<-chan struct{})(current.done), replacement.predecessor, "the new server waits for the old one")
	require.Eventually(t, current.isClosed, time.Second, 5*time.Millisecond)
	require.ErrorIs(t, current.closeError(), errTailscaleSuperseded)
	_, err = current.start()
	require.ErrorIs(t, err, errTailscaleSuperseded)
}

func TestTailscaleSessionPoolLingersBeforeClosing(t *testing.T) {
	previous := tailscaleSessionLinger
	tailscaleSessionLinger = 20 * time.Millisecond
	defer func() { tailscaleSessionLinger = previous }()

	pool := newTailscaleSessionPool()
	session, err := pool.acquire("/state/a", "key", 1, testSessionFactory("/state/a", "key"))
	require.NoError(t, err)
	pool.release(session)

	// A newer outbound picking the session up inside the linger keeps it.
	again, err := pool.acquire("/state/a", "key", 2, testSessionFactory("/state/a", "key"))
	require.NoError(t, err)
	require.Same(t, session, again)
	time.Sleep(3 * tailscaleSessionLinger)
	require.False(t, session.isClosed())

	pool.release(again)
	require.Eventually(t, session.isClosed, time.Second, 5*time.Millisecond)
	require.Nil(t, pool.peek("/state/a", "key"))
	require.Nil(t, session.Routes(), "a closed session publishes no routes")
}

func TestTailscaleSessionPoolRetiresForAFreshStart(t *testing.T) {
	pool := newTailscaleSessionPool()
	session, err := pool.acquire("/state/a", "key", 1, testSessionFactory("/state/a", "key"))
	require.NoError(t, err)
	pool.retire(session)
	require.ErrorIs(t, session.closeError(), errTailscaleRetired)

	fresh, err := pool.acquire("/state/a", "key", 1, testSessionFactory("/state/a", "key"))
	require.NoError(t, err)
	require.NotSame(t, session, fresh)
	require.Nil(t, fresh.predecessor)
	require.Empty(t, pool.closing)
}

func TestForgetTailscaleStateDeletesIdentity(t *testing.T) {
	previousHome := C.Path.HomeDir()
	home := t.TempDir()
	C.SetHomeDir(home)
	defer C.SetHomeDir(previousHome)

	stateDir := filepath.Join(home, "tailscale-networks", "network")
	require.NoError(t, os.MkdirAll(stateDir, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(stateDir, tailscaleStateFileName), []byte("{}"), 0o600))

	parsedBefore := tailscaleOutboundSeq.Add(1)
	session, err := tailscaleSessions.acquire(stateDir, "key", parsedBefore, testSessionFactory(stateDir, "key"))
	require.NoError(t, err)

	require.NoError(t, ForgetTailscaleState("tailscale-networks/network/"))
	require.True(t, session.isClosed())
	require.ErrorIs(t, session.closeError(), errTailscaleRemoved)
	_, err = os.Stat(stateDir)
	require.True(t, os.IsNotExist(err))
	_, err = tailscaleSessions.acquire(stateDir, "key", parsedBefore, testSessionFactory(stateDir, "key"))
	require.ErrorIs(t, err, errTailscaleRemoved)

	// A network restored later is parsed again and may use the directory.
	restored, err := tailscaleSessions.acquire(stateDir, "key", tailscaleOutboundSeq.Add(1), testSessionFactory(stateDir, "key"))
	require.NoError(t, err)
	tailscaleSessions.retire(restored)

	require.Error(t, ForgetTailscaleState(""))
}

func TestTailscaleSignedInNeedsALoginProfile(t *testing.T) {
	dir := t.TempDir()
	require.False(t, tailscaleSignedIn(dir), "no state file")

	write := func(profiles string) {
		t.Helper()
		data, err := json.Marshal(map[string][]byte{
			"_machinekey": []byte("privkey:00"),
			"_profiles":   []byte(profiles),
		})
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(dir, tailscaleStateFileName), data, 0o600))
	}
	write(`{}`)
	require.False(t, tailscaleSignedIn(dir), "a node that never signed in, or logged out")
	write(`{"a1b2":{"ID":"a1b2"}}`)
	require.True(t, tailscaleSignedIn(dir))
	require.NoError(t, os.WriteFile(filepath.Join(dir, tailscaleStateFileName), []byte("not json"), 0o600))
	require.False(t, tailscaleSignedIn(dir))
}

func TestTailscaleHostDialerSessionDoesNotKeepThePreviousName(t *testing.T) {
	saved := HostTailscaleDialer
	t.Cleanup(func() { HostTailscaleDialer = saved })
	HostTailscaleDialer = func(node, proxy, bind string, allowOther bool) C.Dialer { return nil }
	base := TailscaleOption{Name: "Home", StateDir: "/state/a", Hostname: "phone", BasicOption: BasicOption{DialerProxy: "Relay"}}
	renamed := base
	renamed.Name = "Renamed"
	require.NotEqual(t, tailscaleSessionKey(base), tailscaleSessionKey(renamed))
	renamed.DialerProxy, base.DialerProxy = "", ""
	require.Equal(t, tailscaleSessionKey(base), tailscaleSessionKey(renamed))
}

func TestTailscaleSessionKeyTracksServerOptions(t *testing.T) {
	base := TailscaleOption{Name: "Home", StateDir: "/state/a", Hostname: "phone"}
	renamed := base
	renamed.Name = "Renamed"
	renamed.UDP = true
	require.Equal(t, tailscaleSessionKey(base), tailscaleSessionKey(renamed))

	for _, change := range []func(*TailscaleOption){
		func(o *TailscaleOption) { o.Hostname = "laptop" },
		func(o *TailscaleOption) { o.ControlURL = "https://headscale.example" },
		func(o *TailscaleOption) { o.ExitNode = "auto:any" },
		func(o *TailscaleOption) { o.DialerProxy = "Relay" },
		func(o *TailscaleOption) { accept := true; o.AcceptRoutes = &accept },
	} {
		changed := base
		change(&changed)
		require.NotEqual(t, tailscaleSessionKey(base), tailscaleSessionKey(changed))
	}
}

func testPeer(dnsName string, online bool, addrs ...string) *ipnstate.PeerStatus {
	peer := &ipnstate.PeerStatus{DNSName: dnsName, Online: online, HostName: dnsName}
	for _, addr := range addrs {
		peer.TailscaleIPs = append(peer.TailscaleIPs, netip.MustParseAddr(addr))
	}
	return peer
}

func TestBuildTailnetRoutes(t *testing.T) {
	status := &ipnstate.Status{
		BackendState:   ipn.Running.String(),
		Self:           testPeer("Local.tail1234.ts.net.", true, "100.64.0.1"),
		CurrentTailnet: &ipnstate.TailnetStatus{MagicDNSSuffix: "tail1234.ts.net"},
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			key.NewNode().Public(): testPeer("nas.tail1234.ts.net.", true, "100.64.0.2", "fd7a:115c:a1e0::2"),
			key.NewNode().Public(): testPeer("office.tail1234.ts.net.", false, "100.64.0.3"),
			key.NewNode().Public(): testPeer("office.shared.ts.net.", true, "100.64.0.4"),
		},
	}
	routes := tailnetRoutes(status, true, true, tailcfg.DNSConfig{})
	for _, host := range []string{"nas", "nas.tail1234.ts.net", "printer.tail1234.ts.net", "tail1234.ts.net", "office.shared.ts.net"} {
		require.True(t, routes.MatchHost(host), host)
	}
	require.True(t, routes.MatchHost("office"))
	require.True(t, routes.MatchHost("local"))
	require.False(t, tailnetRoutes(status, true, false, tailcfg.DNSConfig{}).MatchHost("local"))
	status.Peer[key.NewNode().Public()] = testPeer("local.tail1234.ts.net.", true)
	require.False(t, tailnetRoutes(status, true, true, tailcfg.DNSConfig{}).MatchHost("local"))
	status.Peer[key.NewNode().Public()] = testPeer("OFFICE.tail1234.ts.net.", true)
	require.False(t, tailnetRoutes(status, true, true, tailcfg.DNSConfig{}).MatchHost("office"))
	require.False(t, tailnetRoutes(status, true, false, tailcfg.DNSConfig{}).MatchHost("nas"))
	for _, addr := range []string{"100.64.0.2", "fd7a:115c:a1e0::2", "100.64.0.3", "100.64.0.4"} {
		require.True(t, routes.MatchAddr(netip.MustParseAddr(addr)), addr)
	}
	require.False(t, routes.MatchAddr(netip.MustParseAddr("100.64.0.9")))

	// A Headscale base domain may also serve public sites, so only its peers
	// are claimed, not the whole domain.
	status.CurrentTailnet.MagicDNSSuffix = "example.com"
	status.Peer[key.NewNode().Public()] = testPeer("vault.example.com.", true, "100.64.0.5")
	routes = tailnetRoutes(status, true, true, tailcfg.DNSConfig{})
	require.True(t, routes.MatchHost("vault.example.com"))
	require.True(t, routes.MatchHost("vault"))
	require.False(t, routes.MatchHost("www.example.com"))
	require.False(t, routes.MatchHost("example.com"))

	status.BackendState = ipn.NeedsLogin.String()
	require.Nil(t, tailnetRoutes(status, true, true, tailcfg.DNSConfig{}))
}

func TestBuildTailnetRoutesClaimsApprovedSubnets(t *testing.T) {
	router := testPeer("router.tail1234.ts.net.", true, "100.64.0.6")
	primary := views.SliceOf([]netip.Prefix{
		netip.MustParsePrefix("198.51.100.0/24"),
		netip.MustParsePrefix("2001:db8:42::/64"),
		netip.MustParsePrefix("0.0.0.0/0"),
	})
	router.PrimaryRoutes = &primary
	status := &ipnstate.Status{
		BackendState: ipn.Running.String(),
		Peer:         map[key.NodePublic]*ipnstate.PeerStatus{key.NewNode().Public(): router},
	}
	routes := tailnetRoutes(status, true, true, tailcfg.DNSConfig{})
	for _, addr := range []string{"100.64.0.6", "198.51.100.7", "2001:db8:42::7", "::ffff:198.51.100.7"} {
		require.True(t, routes.MatchAddr(netip.MustParseAddr(addr)), addr)
	}
	// An exit default is not a subnet.
	require.False(t, routes.MatchAddr(netip.MustParseAddr("203.0.113.7")))

	// Without accepted routes tsnet cannot reach the subnet, so it stays unclaimed.
	routes = tailnetRoutes(status, false, true, tailcfg.DNSConfig{})
	require.True(t, routes.MatchAddr(netip.MustParseAddr("100.64.0.6")))
	require.False(t, routes.MatchAddr(netip.MustParseAddr("198.51.100.7")))
}

func TestTailscaleStatusOmitsCredentials(t *testing.T) {
	session := new(tailscaleSession)
	status := session.statusFrom(&ipnstate.Status{
		BackendState:   ipn.Running.String(),
		TailscaleIPs:   []netip.Addr{netip.MustParseAddr("100.64.0.1")},
		CurrentTailnet: &ipnstate.TailnetStatus{Name: "user@example.com", MagicDNSSuffix: "tail1234.ts.net"},
		Self:           &ipnstate.PeerStatus{DNSName: "phone.tail1234.ts.net."},
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			key.NewNode().Public(): testPeer("b.tail1234.ts.net.", false, "100.64.0.3"),
			key.NewNode().Public(): testPeer("a.tail1234.ts.net.", true, "100.64.0.2"),
		},
	}, time.Now())
	require.Equal(t, "Running", status.State)
	require.Equal(t, "user@example.com", status.Tailnet)
	require.Equal(t, "tail1234.ts.net", status.MagicDNSSuffix)
	require.Equal(t, "phone.tail1234.ts.net", status.Self.Name)
	require.Equal(t, []string{"100.64.0.1"}, status.Self.Addresses)
	require.Equal(t, "a.tail1234.ts.net", status.Peers[0].Name, "online peers first")
	require.Equal(t, "b.tail1234.ts.net", status.Peers[1].Name)
}

type testPeerClient struct {
	status    *ipnstate.Status
	result    ipnstate.PingResult
	statusErr error
	pingErr   error
	onPing    func()
	calls     int
}

func (c *testPeerClient) Status(context.Context) (*ipnstate.Status, error) {
	return c.status, c.statusErr
}
func (c *testPeerClient) Ping(_ context.Context, addr netip.Addr, kind tailcfg.PingType) (*ipnstate.PingResult, error) {
	c.calls++
	if c.onPing != nil {
		c.onPing()
	}
	if kind != tailcfg.PingDisco || addr.String() != c.result.IP {
		return nil, errPeerUnavailable
	}
	return &c.result, c.pingErr
}

func TestTailscaleDeviceTraffic(t *testing.T) {
	peer := testPeer("desk.test.", true)
	peer.RxBytes, peer.TxBytes = 13, 47
	got := tailscaleDeviceFrom(peer)
	if got.Rx != 13 || got.Tx != 47 {
		t.Fatalf("rx=%d tx=%d", got.Rx, got.Tx)
	}
}

func TestTailscaleDeviceBoundedActivity(t *testing.T) {
	peer := testPeer("nas.example.", true, "100.64.0.6", "fd7a:115c:a1e0::2")
	peer.ID = "stable-a"
	peer.LastHandshake = time.UnixMilli(123456)
	peer.PeerRelay = "192.0.2.10:31000:vni:2"
	primary := views.SliceOf([]netip.Prefix{netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")})
	peer.PrimaryRoutes = &primary
	status := &ipnstate.Status{BackendState: "Running", Peer: map[key.NodePublic]*ipnstate.PeerStatus{key.NewNode().Public(): peer}}
	session := new(tailscaleSession)
	old := time.Now()
	device := session.statusFrom(status, old).Peers[0]
	require.NotEmpty(t, device.Ticket)
	require.Equal(t, int64(123456), device.LastHandshake)
	require.True(t, device.PeerRelay)
	require.False(t, device.Direct)
	require.Equal(t, []string{"198.51.100.0/24"}, device.PrimaryRoutes)
	data, err := json.Marshal(device)
	require.NoError(t, err)
	require.NotContains(t, string(data), "stable-a")
	require.NotContains(t, string(data), "192.0.2.10")
	index := session.peers.Load()
	index.connected(netip.MustParseAddr("198.51.100.2"))
	require.Zero(t, session.statusFrom(status, time.Now()).Peers[0].LastTCP)
	index.connected(peer.TailscaleIPs[1])
	require.Positive(t, session.statusFrom(status, time.Now()).Peers[0].LastTCP)
	peer.ID = "stable-b"
	replacement := session.statusFrom(status, time.Now()).Peers[0]
	require.NotEqual(t, device.Ticket, replacement.Ticket)
	index.connected(peer.TailscaleIPs[0])
	require.Zero(t, session.statusFrom(status, time.Now()).Peers[0].LastTCP)
	session.trackPeers(&ipnstate.Status{}, old)
	require.Len(t, session.peers.Load().byIP, 2)
	session.trackPeers(&ipnstate.Status{}, time.Now())
	require.Empty(t, session.peers.Load().byIP)
}

func TestTailscalePingTimeout(t *testing.T) {
	const addr = "100.64.0.6"
	peer := testPeer("device.test.", true, addr)
	peer.ID = "peer"
	client := &testPeerClient{
		status: &ipnstate.Status{BackendState: "Running", Peer: map[key.NodePublic]*ipnstate.PeerStatus{key.NewNode().Public(): peer}},
		result: ipnstate.PingResult{IP: addr, NodeIP: addr, LatencySeconds: 0.012},
	}
	session := new(tailscaleSession)
	ticket := session.statusFrom(client.status, time.Now()).Peers[0].Ticket
	ctx := context.Background()
	client.statusErr = context.DeadlineExceeded
	_, err := session.pingDevice(ctx, client, ticket)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.Zero(t, client.calls)
	client.statusErr = nil
	client.pingErr = context.DeadlineExceeded
	ping, err := session.pingDevice(ctx, client, ticket)
	require.NoError(t, err)
	require.True(t, ping.TimedOut)
	client.pingErr = nil
	client.onPing = func() { client.statusErr = context.DeadlineExceeded }
	_, err = session.pingDevice(ctx, client, ticket)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.Equal(t, 2, client.calls)
}

func TestTailscalePingDevice(t *testing.T) {
	const addr = "100.64.0.6"
	peer := testPeer("nas.example.", true, addr)
	peer.ID = "stable-a"
	client := &testPeerClient{status: &ipnstate.Status{BackendState: "Running", Peer: map[key.NodePublic]*ipnstate.PeerStatus{key.NewNode().Public(): peer}}}
	ctx := context.Background()
	session := new(tailscaleSession)
	ticket := session.statusFrom(client.status, time.Now()).Peers[0].Ticket
	for _, input := range []string{"", addr, "nas.example.", "stable-a", new(tailscaleSession).statusFrom(client.status, time.Now()).Peers[0].Ticket} {
		_, err := session.pingDevice(ctx, client, input)
		require.ErrorIs(t, err, errPeerUnavailable)
	}
	peer.Expired = true
	_, err := session.pingDevice(ctx, client, ticket)
	require.ErrorIs(t, err, errPeerUnavailable)
	require.Zero(t, client.calls)
	peer.Expired = false
	for path, sample := range map[string]ipnstate.PingResult{
		"direct":  {Endpoint: "192.0.2.10:41000"},
		"peer":    {PeerRelay: "192.0.2.10:31000:vni:2"},
		"derp":    {DERPRegionID: 1, DERPRegionCode: "test"},
		"unknown": {},
	} {
		sample.IP = addr
		sample.NodeIP = addr
		sample.LatencySeconds = 0.0125
		client.result = sample
		result, err := session.pingDevice(ctx, client, ticket)
		require.NoError(t, err)
		require.Equal(t, path, result.Path)
		require.InDelta(t, 12.5, result.Millis, 0.001)
		encoded, err := json.Marshal(result)
		require.NoError(t, err)
		require.NotContains(t, string(encoded), "192.0.2.10")
	}
	client.result.NodeIP = "100.64.0.8"
	_, err = session.pingDevice(ctx, client, ticket)
	require.ErrorIs(t, err, errPeerUnavailable)
	client.result.NodeIP = addr
	client.onPing = func() { peer.ID = "replacement" }
	_, err = session.pingDevice(ctx, client, ticket)
	require.ErrorIs(t, err, errPeerUnavailable)
	require.Equal(t, 6, client.calls)
}

func TestTailscaleSharedSessionKeepsNewestOwner(t *testing.T) {
	pool := newTailscaleSessionPool()
	current, err := pool.acquire("/state/a", "key", 1, testSessionFactory("/state/a", "key"))
	require.NoError(t, err)
	shared, err := pool.acquire("/state/a", "key", 3, testSessionFactory("/state/a", "key"))
	require.NoError(t, err)
	require.Same(t, current, shared)
	_, err = pool.acquire("/state/a", "stale", 2, testSessionFactory("/state/a", "stale"))
	require.ErrorIs(t, err, errTailscaleSuperseded)
	require.False(t, current.isClosed())
}

func TestTailscalePrefsClearSavedExitNode(t *testing.T) {
	for _, exit := range []string{"", "auto:any", "100.64.0.2"} {
		t.Run(exit, func(t *testing.T) {
			prefs := &ipn.Prefs{
				ExitNodeID:             "old-exit",
				ExitNodeIP:             netip.MustParseAddr("100.64.0.9"),
				AutoExitNode:           "any",
				ExitNodeAllowLANAccess: true,
			}
			patch := buildTailscaleMaskedPrefs(TailscaleOption{ExitNode: exit})
			require.NotNil(t, patch)
			prefs.ApplyEdits(patch)
			require.Empty(t, prefs.ExitNodeID)
			require.False(t, prefs.ExitNodeIP.IsValid())
			require.False(t, prefs.ExitNodeAllowLANAccess)
			if exit == "auto:any" {
				require.Equal(t, "any", string(prefs.AutoExitNode))
			} else {
				require.Empty(t, prefs.AutoExitNode)
			}
		})
	}
}

func TestTailscaleSessionPoolReleasesClosedSessions(t *testing.T) {
	pool := newTailscaleSessionPool()
	session, err := pool.acquire("/state/a", "first", 1, testSessionFactory("/state/a", "first"))
	require.NoError(t, err)
	next, err := pool.acquire("/state/a", "second", 2, testSessionFactory("/state/a", "second"))
	require.NoError(t, err)
	<-session.done
	pool.retire(next)
	pool.mu.Lock()
	defer pool.mu.Unlock()
	require.Empty(t, pool.byDir)
	require.Empty(t, pool.closing)
}

type testTailnetRoutes struct{ routes *tailnet.Routes }

func (s testTailnetRoutes) Routes() *tailnet.Routes { return s.routes }

func TestTailscaleTrafficNeverBeginsALogin(t *testing.T) {
	useTailscaleHome(t)
	tailscale, err := NewTailscale(TailscaleOption{Name: "Idle", StateDir: "tailscale-networks/idle"})
	require.NoError(t, err)
	t.Cleanup(func() { _ = tailscale.Close() })
	_, err = tailscale.DialContext(context.Background(), &C.Metadata{
		NetWork: C.TCP, DstIP: netip.MustParseAddr("100.64.0.2"), DstPort: 80,
	})
	require.ErrorIs(t, err, errTailscaleNeedsLogin)
	status, err := tailscale.Status(context.Background())
	require.NoError(t, err)
	require.Equal(t, TailscaleIdle, status.State, "a dial started the network")
}

func ownTailscaleSession(tailscale *Tailscale) *tailscaleSession {
	tailscale.mu.Lock()
	defer tailscale.mu.Unlock()
	return tailscale.session
}

// A config apply while control waits for the user replaces the outbound that
// began the login; the new outbound takes the session over, so the linger
// does not end the login and the routes stay published.
func TestTailscaleApplyDuringLoginKeepsTheSession(t *testing.T) {
	useTailscaleHome(t)
	previousLinger := tailscaleSessionLinger
	tailscaleSessionLinger = 20 * time.Millisecond
	t.Cleanup(func() { tailscaleSessionLinger = previousLinger })

	option := TailscaleOption{Name: "Pending", StateDir: "tailscale-networks/pending"}
	replaced, err := NewTailscale(option)
	require.NoError(t, err)
	// What Login leaves while control waits: a started session whose backend
	// is up, and no saved login profile yet.
	session, err := replaced.acquireSession("")
	require.NoError(t, err)
	session.mu.Lock()
	session.started = true
	session.mu.Unlock()
	session.setBackendInitialized(nil)
	session.routes.Store(tailnet.NewRoutes(nil, []string{"nas"}, nil, nil))

	current, err := NewTailscale(option)
	require.NoError(t, err)
	t.Cleanup(func() { _ = current.Close() })
	// The apply closes the replaced outbound, then warms the new one.
	require.NoError(t, replaced.Close())
	current.Warm()

	require.Eventually(t, func() bool {
		return ownTailscaleSession(current) == session
	}, time.Second, 5*time.Millisecond, "the new outbound takes the login session over")
	time.Sleep(5 * tailscaleSessionLinger)
	require.False(t, session.isClosed(), "the login outlives the linger")
	require.NotNil(t, tailnet.Lookup("Pending"))
	tailscaleSessions.mu.Lock()
	refs := session.refs
	tailscaleSessions.mu.Unlock()
	require.Equal(t, 1, refs)
}

// brokenTailscaleStateDir puts a file where the state directory belongs, so
// tsnet fails to start at once, before it touches the network.
func brokenTailscaleStateDir(t *testing.T, name string) string {
	t.Helper()
	networks := filepath.Join(C.Path.HomeDir(), "tailscale-networks")
	require.NoError(t, os.MkdirAll(networks, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(networks, name), nil, 0o600))
	return "tailscale-networks/" + name
}

func TestTailscaleLoginRetriesAFailedStart(t *testing.T) {
	useTailscaleHome(t)
	tailscale, err := NewTailscale(TailscaleOption{Name: "Broken", StateDir: brokenTailscaleStateDir(t, "broken")})
	require.NoError(t, err)
	t.Cleanup(func() { _ = tailscale.Close() })

	loginErr := tailscale.Login(context.Background(), "")
	require.Error(t, loginErr)
	failed := ownTailscaleSession(tailscale)
	require.True(t, failed.isClosed())
	status, err := tailscale.Status(context.Background())
	require.NoError(t, err)
	require.Equal(t, TailscaleIdle, status.State)
	require.Equal(t, loginErr.Error(), status.Error)

	// Traffic keeps the error instead of starting tsnet for every connection.
	_, err = tailscale.DialContext(context.Background(), &C.Metadata{
		NetWork: C.TCP, DstIP: netip.MustParseAddr("100.64.0.2"), DstPort: 80,
	})
	require.EqualError(t, err, loginErr.Error())
	require.Same(t, failed, ownTailscaleSession(tailscale))

	require.EqualError(t, tailscale.Login(context.Background(), ""), loginErr.Error())
	retried := ownTailscaleSession(tailscale)
	require.NotSame(t, failed, retried, "Login starts a fresh session")
	require.True(t, retried.isClosed())
}

func TestTailscaleWarmRetriesAFailedStart(t *testing.T) {
	useTailscaleHome(t)
	tailscale, err := NewTailscale(TailscaleOption{
		Name: "BrokenKey", StateDir: brokenTailscaleStateDir(t, "broken-key"), AuthKey: "tskey-auth-test",
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = tailscale.Close() })

	failedStart := func(previous *tailscaleSession) func() bool {
		return func() bool {
			session := ownTailscaleSession(tailscale)
			return session != nil && session != previous && session.isClosed()
		}
	}
	tailscale.Warm()
	require.Eventually(t, failedStart(nil), time.Second, 5*time.Millisecond)
	failed := ownTailscaleSession(tailscale)
	tailscale.Warm()
	require.Eventually(t, failedStart(failed), time.Second, 5*time.Millisecond, "Warm starts a fresh session")
}

func TestTailscaleExitNodeKeepsPublicNamesInTheTailnet(t *testing.T) {
	useTailscaleHome(t)
	tailscale, err := NewTailscale(TailscaleOption{
		Name: "Exit", StateDir: "tailscale-networks/exit", ExitNode: "auto",
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = tailscale.Close() })
	subnetHost := netip.MustParseAddr("198.51.100.1")
	unregister := tailnet.Register("Exit", testTailnetRoutes{tailnet.NewRoutes(
		nil, nil, nil, []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")},
	)})
	t.Cleanup(unregister)
	previous := resolver.DirectHostResolver.Load()
	resolver.DirectHostResolver.Store(fixtureLocalResolver{"nas.fixture.invalid": subnetHost})
	t.Cleanup(func() { resolver.DirectHostResolver.Store(previous) })

	// The exit node's DNS answers public names, so the local answer is unused.
	_, ok := tailscale.routedAddr(context.Background(), &C.Metadata{Host: "nas.fixture.invalid"})
	require.False(t, ok)
	addr, ok := tailscale.routedAddr(context.Background(), &C.Metadata{Host: "nas.fixture.invalid", DstIP: subnetHost})
	require.True(t, ok, "an address the rules resolved into the tailnet is still dialed")
	require.Equal(t, subnetHost, addr)
}

type controlRuleDialer struct {
	C.Tunnel
	pick    C.Proxy
	rule    C.Rule
	got     *C.Metadata
	proxies map[string]C.Proxy
}

func (d *controlRuleDialer) Proxies() map[string]C.Proxy { return d.proxies }

func (d *controlRuleDialer) DialTCPByRules(_ context.Context, metadata *C.Metadata, check func(C.Proxy, C.Rule) error) (C.Conn, error) {
	d.got = metadata
	return nil, check(d.pick, d.rule)
}

type controlSystemDialer struct {
	C.Dialer
	dialed []string
}

func (d *controlSystemDialer) DialContext(_ context.Context, _, address string) (net.Conn, error) {
	d.dialed = append(d.dialed, address)
	return nil, nil
}

type controlTestProxy struct {
	C.Proxy
	kind   C.AdapterType
	dialer string
}

func (p controlTestProxy) ProxyInfo() C.ProxyInfo { return C.ProxyInfo{DialerProxy: p.dialer} }

func (p controlTestProxy) Type() C.AdapterType              { return p.kind }
func (p controlTestProxy) Unwrap(*C.Metadata, bool) C.Proxy { return nil }

type controlTailnetRule struct{ C.Rule }

func (controlTailnetRule) RuleType() C.RuleType { return C.Tailnet }

func TestTailscaleControlFollowsRules(t *testing.T) {
	rules := &controlRuleDialer{pick: controlTestProxy{kind: C.Direct}}
	system := &controlSystemDialer{}
	route := newTailscaleControlRoute(TailscaleOption{BasicOption: BasicOption{TunnelForAPI: rules}}, system)
	control := netip.MustParseAddr("192.200.0.113")
	d := &tsdial.Dialer{ControlDialer: route.DialContext, SystemDialer: system.DialContext}

	_, err := d.ControlDial(context.Background(), "tcp", "192.200.0.113:443")
	require.NoError(t, err)
	require.Equal(t, "controlplane.tailscale.com", rules.got.Host)
	require.Equal(t, control, rules.got.DstIP)
	_, err = d.SystemDial(context.Background(), "tcp", "199.38.181.104:443")
	require.NoError(t, err)
	require.Equal(t, []string{"199.38.181.104:443"}, system.dialed, "DERP keeps the system dialer")

	rules.pick = controlTestProxy{kind: C.Tailscale}
	_, err = route.DialContext(context.Background(), "tcp", "192.200.0.113:443")
	require.ErrorIs(t, err, errTailscaleControlLoop)
	rules.proxies = map[string]C.Proxy{"Tailnet": controlTestProxy{kind: C.Tailscale}}
	rules.pick = controlTestProxy{kind: C.Vmess, dialer: "Tailnet"}
	_, err = route.DialContext(context.Background(), "tcp", "192.200.0.113:443")
	require.ErrorIs(t, err, errTailscaleControlLoop, "a chain through the tailnet")
	rules.rule = controlTailnetRule{}
	_, err = route.DialContext(context.Background(), "tcp", "192.200.0.113:443")
	require.NoError(t, err)
	require.Len(t, system.dialed, 2, "a server inside a learned route is dialed outside it")
}

func TestTailscaleExitSelectionAndShortNames(t *testing.T) {
	a := testPeer("Edge.home.ts.net.", true, "100.64.0.2", "fd7a:115c:a1e0::2")
	b := testPeer("edge.shared.ts.net.", false, "100.64.0.3")
	a.ID, a.ExitNodeOption = "n-A", true
	b.ID, b.ExitNodeOption = "n-B", true
	status := &ipnstate.Status{BackendState: ipn.Running.String(), MagicDNSSuffix: "home.ts.net", Peer: map[key.NodePublic]*ipnstate.PeerStatus{key.NewNode().Public(): a, key.NewNode().Public(): b}}
	for _, v := range []string{"Edge", "edge.home.TS.net.", "N-a", "100.64.0.2", "fd7a:115c:a1e0:0:0:0:0:2", "auto"} {
		require.Equal(t, a.ID, resolveTailnetExit(v, status), v)
	}
	for _, v := range []string{"none", "n-B", "edge.shared.ts.net", "100.64.0.3"} {
		require.Empty(t, resolveTailnetExit(v, status))
	}
	b.Online = true
	addrs := b.TailscaleIPs
	b.TailscaleIPs = nil
	require.Equal(t, a.ID, resolveTailnetExit("auto", status))
	require.Empty(t, resolveTailnetExit("n-B", status))
	b.TailscaleIPs = addrs
	require.Empty(t, resolveTailnetExit("auto", status))
	b.DNSName = "other.shared.ts.net."
	require.False(t, tailnetRoutes(status, true, true, tailcfg.DNSConfig{}).MatchHost("other"))
	require.False(t, tailnetRoutes(status, true, false, tailcfg.DNSConfig{}).MatchHost("edge"))
	require.True(t, tailnetRoutes(status, true, true, tailcfg.DNSConfig{}).MatchHost("edge"))
	a.Expired = true
	require.Equal(t, b.ID, resolveTailnetExit("auto", status))
	b.Online = false
	require.Empty(t, resolveTailnetExit("auto", status))
	_, err := NewTailscale(TailscaleOption{ListenPort: 65536})
	require.Error(t, err)
}

func TestTailscaleDNSAndRelaySettings(t *testing.T) {
	status := &ipnstate.Status{BackendState: ipn.Running.String(), MagicDNSSuffix: "home.ts.net"}
	dns := tailcfg.DNSConfig{ExtraRecords: []tailcfg.DNSRecord{{Name: "NAS.home.ts.net.", Value: "100.64.0.1"}, {Name: "other.shared.ts.net", Value: "100.64.0.2"}}}
	r := tailnetRoutes(status, false, true, dns)
	require.True(t, r.MatchHost("nas"))
	require.False(t, r.MatchHost("other"))
	require.True(t, r.MatchHost("other.shared.ts.net"))
	require.False(t, tailnetRoutes(status, false, false, dns).MatchHost("nas"))
	useTailscaleHome(t)
	node, err := NewTailscale(TailscaleOption{Name: "work", DNSServers: []string{"system", "100.64.0.2", "100.64.0.2:5353", "[fd00::1]:5354"}, UnderlyingProxy: "via"})
	require.NoError(t, err)
	defer node.Close()
	require.Equal(t, "via", node.ProxyInfo().DialerProxy)
	require.Equal(t, []string{"100.64.0.2", "100.64.0.2:5353", "[fd00::1]:5354"}, node.serverFactory()("").TailnetResolvers)
	for _, s := range []string{"224.0.0.1:53", "1.2.3.4:0", "[fd00::1]:65536", "tls://1.1.1.1", "[::ffff:224.0.0.1]:53", "[fe80::1%en0]:53"} {
		_, e := NewTailscale(TailscaleOption{DNSServers: []string{s}})
		require.Error(t, e)
	}
	require.True(t, node.serverFactory()("").DERPOnly)
	_, err = NewTailscale(TailscaleOption{BasicOption: BasicOption{DialerProxy: "first"}, UnderlyingProxy: "second"})
	require.Error(t, err)
}

func TestTailscaleInterfaceEndpointChanges(t *testing.T) {
	itf := &iface.Interface{Addresses: []netip.Prefix{netip.MustParsePrefix("192.0.2.5/24"), netip.MustParsePrefix("2001:db8::5/64")}}
	old := netip.MustParseAddr("192.0.2.5")
	require.True(t, tailnetLocalAddress(itf, old))
	require.True(t, tailnetLocalAddress(itf, netip.MustParseAddr("2001:db8::5")))
	require.False(t, tailnetLocalAddress(itf, netip.MustParseAddr("192.0.2.6")))
	itf.Addresses = []netip.Prefix{netip.MustParsePrefix("192.0.2.6/24")}
	require.False(t, tailnetLocalAddress(itf, old))
}

func TestTailscaleInterfaceDoesNotFallBackByDefault(t *testing.T) {
	fallback := &controlSystemDialer{}
	d := &tailnetInterfaceDialer{name: "fixture-missing-interface", fallback: fallback}
	_, err := d.path()
	require.Error(t, err)
	d.allowOther = true
	next, err := d.path()
	require.NoError(t, err)
	require.Same(t, fallback, next)
}

func TestTailscalePrivateSignIn(t *testing.T) {
	useTailscaleHome(t)
	t.Setenv("TS_CONTROL_URL", "https://unrelated.invalid")
	t.Setenv("TS_AUTHKEY", "unused")
	node, err := NewTailscale(TailscaleOption{Name: "login"})
	require.NoError(t, err)
	defer node.Close()
	server := node.serverFactory()("")
	require.Equal(t, ipn.DefaultControlURL, server.ControlURL)
	require.Empty(t, server.AuthKey)
	require.True(t, server.RestrictIngress)
	require.Empty(t, tailnetLogMessage("AuthURL is %v", "https://login.example/identity"))
	require.Empty(t, tailnetLogMessage("go to: %s", "https://control.example/a/random"))
	require.Empty(t, tailnetLogMessage("bad key %s", "tskey-auth-demo"))
	require.Equal(t, "DERP offline", tailnetLogMessage("DERP %s", "offline"))
}

func TestTailscaleEffectiveExit(t *testing.T) {
	before := TailscaleExitChanged
	defer func() { TailscaleExitChanged = before }()
	calls := 0
	TailscaleExitChanged = func() { calls++ }
	s := new(tailscaleSession)
	for _, id := range []tailcfg.StableNodeID{"", "a", "a", "b", "", "", "b"} {
		s.recordExit(id)
	}
	require.Equal(t, 4, calls)
}

type refusedRelay struct {
	C.Dialer
	attempts atomic.Int32
}

func (d *refusedRelay) DialContext(context.Context, string, string) (net.Conn, error) {
	d.attempts.Add(1)
	return nil, errAccessDenied
}

func TestTailscaleControlAndRelayShareAddress(t *testing.T) {
	const ip = "192.0.2.1"
	relay := new(refusedRelay)
	direct := new(atomic.Int32)
	route := newTailscaleControlRoute(TailscaleOption{ControlURL: "https://control.invalid"}, relay)
	route.hostDial = func(context.Context, string, string, string) (net.Conn, error) {
		direct.Add(1)
		return nil, nil
	}
	d := &tsdial.Dialer{ControlDialer: route.DialContext, SystemDialer: relay.DialContext}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	_, err := d.ControlDial(ctx, "tcp4", ip+":443")
	require.NoError(t, err)
	require.Equal(t, int32(1), direct.Load())
	dc := derphttp.NewNetcheckClient(t.Logf, netmon.NewStatic())
	defer dc.Close()
	dc.SetURLDialer(d.SystemDial)
	for _, port := range []int{443, 8443} {
		region := &tailcfg.DERPRegion{RegionID: 1, RegionCode: "fixture", Nodes: []*tailcfg.DERPNode{{
			Name: "1", RegionID: 1, HostName: "control.invalid", IPv4: ip, IPv6: "none", DERPPort: port,
		}}}
		_, _, _, err = dc.DialRegionTLS(ctx, region)
		require.Error(t, err)
	}
	require.Equal(t, int32(1), direct.Load())
	require.Equal(t, int32(2), relay.attempts.Load())
	_, err = d.ControlDial(ctx, "tcp4", "192.0.2.2:443")
	require.NoError(t, err)
	require.Equal(t, int32(2), direct.Load())
	explicit := newTailscaleControlRoute(TailscaleOption{ControlURL: "https://control.invalid", BasicOption: BasicOption{DialerProxy: "via"}}, relay)
	_, err = explicit.DialContext(ctx, "tcp", "control.invalid:443")
	require.ErrorIs(t, err, errAccessDenied)
}
