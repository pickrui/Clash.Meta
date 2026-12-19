//go:build with_gvisor && !no_tailscale

package outbound

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/resolver"
	"github.com/metacubex/mihomo/component/tailnet"
	C "github.com/metacubex/mihomo/constant"
	RC "github.com/metacubex/mihomo/rules/common"
	D "github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// These tests run the outbound against the official Tailscale test control,
// DERP and STUN servers and a real tsnet peer (test/tailscale/fixture). They
// build that fixture with the Go toolchain, so they only run when
// MIHOMO_TAILSCALE_FIXTURE is set.

type tailscaleFixture struct {
	Control string `json:"control"`
	Admin   string `json:"admin"`
	Peer4   string `json:"peer4"`
	Peer6   string `json:"peer6"`
	Suffix  string `json:"suffix"`
}

var (
	tailscaleFixtureBuild  sync.Once
	tailscaleFixtureBinary string
	tailscaleFixtureErr    error
)

func startTailscaleFixture(t *testing.T, args ...string) tailscaleFixture {
	t.Helper()
	if os.Getenv("MIHOMO_TAILSCALE_FIXTURE") == "" {
		t.Skip("set MIHOMO_TAILSCALE_FIXTURE=1 to run against the Tailscale test control server")
	}
	tailscaleFixtureBuild.Do(func() {
		// One path reused by every run, so repeated runs leave one binary.
		dir := filepath.Join(os.TempDir(), "mihomo-tailscale-fixture")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			tailscaleFixtureErr = err
			return
		}
		tailscaleFixtureBinary = filepath.Join(dir, "fixture")
		build := exec.Command("go", "build", "-o", tailscaleFixtureBinary, ".")
		build.Dir = filepath.Join("..", "..", "test", "tailscale", "fixture")
		if output, err := build.CombinedOutput(); err != nil {
			tailscaleFixtureErr = fmt.Errorf("build the fixture: %w\n%s", err, output)
		}
	})
	require.NoError(t, tailscaleFixtureErr)

	cmd := exec.Command(tailscaleFixtureBinary, args...)
	stdin, err := cmd.StdinPipe()
	require.NoError(t, err)
	stdout, err := cmd.StdoutPipe()
	require.NoError(t, err)
	require.NoError(t, cmd.Start())
	t.Cleanup(func() {
		_ = stdin.Close()
		_ = cmd.Wait()
	})

	decoded := make(chan error, 1)
	var fixture tailscaleFixture
	go func() { decoded <- json.NewDecoder(stdout).Decode(&fixture) }()
	select {
	case err := <-decoded:
		require.NoError(t, err)
	case <-time.After(time.Minute):
		t.Fatal("the fixture did not start")
	}
	return fixture
}

func (f tailscaleFixture) completeAuth(t *testing.T, authURL string) {
	t.Helper()
	response, err := http.Get(f.Admin + "/complete-auth?url=" + url.QueryEscape(authURL))
	require.NoError(t, err)
	_ = response.Body.Close()
	require.Equal(t, http.StatusOK, response.StatusCode)
}

func useTailscaleHome(t *testing.T) {
	t.Helper()
	previous := C.Path.HomeDir()
	C.SetHomeDir(t.TempDir())
	t.Cleanup(func() { C.SetHomeDir(previous) })
}

func newFixtureTailscale(t *testing.T, fixture tailscaleFixture, name, stateDir string) *Tailscale {
	return newFixtureTailscaleMode(t, fixture, name, stateDir, false)
}

func newFixtureTailscaleMode(t *testing.T, fixture tailscaleFixture, name, stateDir string, relay bool) *Tailscale {
	t.Helper()
	tailscale, err := NewTailscale(TailscaleOption{
		DERPOnly:          relay,
		Name:              name,
		ControlURL:        fixture.Control,
		StateDir:          stateDir,
		Hostname:          "flclash",
		MagicDNSShortName: new(true),
		UDP:               true,
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = tailscale.Close()
		tailscaleSessions.forget(tailscale.option.StateDir)
	})
	return tailscale
}

func waitTailscaleStatus(t *testing.T, ctx context.Context, tailscale *Tailscale, done func(*TailscaleStatus) bool) *TailscaleStatus {
	t.Helper()
	for {
		status, err := tailscale.Status(ctx)
		require.NoError(t, err)
		if done(status) {
			return status
		}
		select {
		case <-ctx.Done():
			t.Fatalf("status never reached the expected state, last %+v", status)
		case <-time.After(200 * time.Millisecond):
		}
	}
}

func runningWithPeer(status *TailscaleStatus) bool {
	return status.State == "Running" && len(status.Peers) > 0
}

func requireTCPEcho(t *testing.T, ctx context.Context, tailscale *Tailscale, metadata *C.Metadata) {
	t.Helper()
	conn, err := tailscale.DialContext(ctx, metadata)
	require.NoError(t, err)
	defer conn.Close()
	payload := []byte("tailnet tcp echo")
	_, err = conn.Write(payload)
	require.NoError(t, err)
	received := make([]byte, len(payload))
	_, err = io.ReadFull(conn, received)
	require.NoError(t, err)
	require.Equal(t, payload, received)
}

func requireUDPEcho(t *testing.T, ctx context.Context, tailscale *Tailscale, peer netip.Addr) {
	t.Helper()
	metadata := &C.Metadata{NetWork: C.UDP, DstIP: peer, DstPort: 8080}
	conn, err := tailscale.ListenPacketContext(ctx, metadata)
	require.NoError(t, err)
	defer conn.Close()
	payload := []byte("tailnet udp echo")
	target := net.UDPAddrFromAddrPort(netip.AddrPortFrom(peer, 8080))
	received := make([]byte, 64)
	for attempt := 0; attempt < 10; attempt++ {
		_, err = conn.WriteTo(payload, target)
		require.NoError(t, err)
		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
		n, _, err := conn.ReadFrom(received)
		if err == nil {
			require.Equal(t, payload, received[:n])
			return
		}
	}
	t.Fatal("no UDP echo from the peer")
}

func TestTailscaleFixtureHomeDERP(t *testing.T) {
	const authKey = "tskey-auth-fixture"
	fixture := startTailscaleFixture(t, "-auth-key", authKey, "-no-peer")
	useTailscaleHome(t)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	node := newFixtureTailscale(t, fixture, "Relay", "tailscale-networks/relay")
	require.NoError(t, node.Login(ctx, authKey))
	status := waitTailscaleStatus(t, ctx, node, func(st *TailscaleStatus) bool { return st.State == "Running" })
	require.Empty(t, status.Peers)
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		elapsed, err := node.PingPeers(ctx)
		require.NoError(c, err)
		require.Positive(c, elapsed)
	}, 20*time.Second, 200*time.Millisecond)
}

func TestTailscaleFixtureInteractiveLogin(t *testing.T) {
	fixture := startTailscaleFixture(t, "-require-auth")
	useTailscaleHome(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	peer := netip.MustParseAddr(fixture.Peer4)

	tailscale := newFixtureTailscale(t, fixture, "Home", "tailscale-networks/interactive")
	tailscale.Warm()
	time.Sleep(200 * time.Millisecond)
	status, err := tailscale.Status(ctx)
	require.NoError(t, err)
	require.Equal(t, TailscaleIdle, status.State, "warm-up must not request a login page")

	require.NoError(t, tailscale.Login(ctx, ""))
	status = waitTailscaleStatus(t, ctx, tailscale, func(status *TailscaleStatus) bool {
		return status.AuthURL != ""
	})
	require.Equal(t, "NeedsLogin", status.State)
	fixture.completeAuth(t, status.AuthURL)

	status = waitTailscaleStatus(t, ctx, tailscale, runningWithPeer)
	require.Equal(t, fixture.Suffix, status.MagicDNSSuffix)
	require.NotEmpty(t, status.Self.Addresses)
	// One login registers one node: the peer list holds only the fixture peer.
	require.Len(t, status.Peers, 1, "%+v", status.Peers)
	require.Equal(t, "nas."+fixture.Suffix, status.Peers[0].Name)
	require.Contains(t, status.Peers[0].Addresses, fixture.Peer4)

	require.Eventually(t, func() bool {
		return tailnet.Lookup("Home").MatchAddr(peer)
	}, 30*time.Second, 100*time.Millisecond, "routes follow the network map")
	routes := tailnet.Lookup("Home")
	require.True(t, routes.MatchAddr(netip.MustParseAddr(fixture.Peer6)))
	require.True(t, routes.MatchHost("nas"))
	require.True(t, routes.MatchHost("nas."+fixture.Suffix))
	matched, adapter := RC.NewTailnet("Home", "Home").Match(&C.Metadata{DstIP: peer}, C.RuleMatchHelper{})
	require.True(t, matched)
	require.Equal(t, "Home", adapter)

	requireTCPEcho(t, ctx, tailscale, &C.Metadata{NetWork: C.TCP, DstIP: peer, DstPort: 8080})
	requireTCPEcho(t, ctx, tailscale, &C.Metadata{NetWork: C.TCP, Host: "nas." + fixture.Suffix, DstPort: 8080})
	requireUDPEcho(t, ctx, tailscale, peer)
	latency, err := tailscale.PingPeers(ctx)
	require.NoError(t, err)
	require.Greater(t, latency, time.Duration(0))

	ticket := status.Peers[0].Ticket
	require.NotEmpty(t, ticket)
	ping, err := tailscale.PingDevice(ctx, ticket)
	require.NoError(t, err)
	require.Positive(t, ping.Millis)
	require.Contains(t, []string{"direct", "peer", "derp"}, ping.Path)
	status, err = tailscale.Status(ctx)
	require.NoError(t, err)
	require.Positive(t, status.Peers[0].LastTCP)
	// A re-parsed outbound with the same options shares the running session.
	reparsed := newFixtureTailscale(t, fixture, "Home", "tailscale-networks/interactive")
	require.NoError(t, tailscale.Close())
	requireTCPEcho(t, ctx, reparsed, &C.Metadata{NetWork: C.TCP, DstIP: peer, DstPort: 8080})
	status, err = reparsed.Status(ctx)
	require.NoError(t, err)
	require.Equal(t, "Running", status.State)
	selfAddress := status.Self.Addresses[0]

	// Once nothing uses the session it stops; the saved login brings a later
	// config's outbound up by itself, without a login page.
	previousLinger := tailscaleSessionLinger
	tailscaleSessionLinger = 50 * time.Millisecond
	t.Cleanup(func() { tailscaleSessionLinger = previousLinger })
	stateDir := C.Path.Resolve("tailscale-networks/interactive")
	require.NoError(t, reparsed.Close())
	require.Eventually(t, func() bool {
		return tailscaleSessions.peek(stateDir, reparsed.sessionKey) == nil
	}, 5*time.Second, 20*time.Millisecond, "an unused session stops after the linger")
	restarted := newFixtureTailscale(t, fixture, "Home", "tailscale-networks/interactive")
	restarted.Warm()
	status = waitTailscaleStatus(t, ctx, restarted, runningWithPeer)
	require.Equal(t, selfAddress, status.Self.Addresses[0])
	_, err = restarted.PingDevice(ctx, ticket)
	require.ErrorIs(t, err, errPeerUnavailable)
	restarted.currentSession().peers.Store(nil)
	requireTCPEcho(t, ctx, restarted, &C.Metadata{NetWork: C.TCP, DstIP: peer, DstPort: 8080})
	status, err = restarted.Status(ctx)
	require.NoError(t, err)
	require.Positive(t, status.Peers[0].LastTCP, "first dial before the route watcher publishes")

	// Logging out resets tsnet to the default control server; the next login
	// must still go to the configured one.
	require.NoError(t, restarted.Logout(ctx))
	status, err = restarted.Status(ctx)
	require.NoError(t, err)
	require.Equal(t, TailscaleIdle, status.State)
	require.Nil(t, tailnet.Lookup("Home"))
	require.ErrorIs(t, restarted.Logout(ctx), errTailscaleNotRunning)
	require.NoError(t, restarted.Login(ctx, ""))
	status = waitTailscaleStatus(t, ctx, restarted, func(status *TailscaleStatus) bool {
		return status.AuthURL != ""
	})
	require.True(t, strings.HasPrefix(status.AuthURL, fixture.Control), status.AuthURL)
	fixture.completeAuth(t, status.AuthURL)
	waitTailscaleStatus(t, ctx, restarted, runningWithPeer)

	require.NoError(t, ForgetTailscaleState("tailscale-networks/interactive"))
	_, err = os.Stat(stateDir)
	require.True(t, os.IsNotExist(err))
	_, err = restarted.DialContext(ctx, &C.Metadata{NetWork: C.TCP, DstIP: peer, DstPort: 8080})
	require.ErrorIs(t, err, errTailscaleRemoved)
}

func TestTailscaleFixtureSubnetRoute(t *testing.T) {
	const authKey = "tskey-auth-fixture"
	fixture := startTailscaleFixture(t, "-auth-key", authKey, "-subnet", "198.51.100.0/24")
	useTailscaleHome(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	host := netip.MustParseAddr("198.51.100.1")

	acceptRoutes := true
	tailscale, err := NewTailscale(TailscaleOption{
		Name:         "Office",
		ControlURL:   fixture.Control,
		StateDir:     "tailscale-networks/subnet",
		Hostname:     "flclash",
		AuthKey:      authKey,
		AcceptRoutes: &acceptRoutes,
		UDP:          true,
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = tailscale.Close()
		tailscaleSessions.forget(tailscale.option.StateDir)
	})
	tailscale.Warm()
	waitTailscaleStatus(t, ctx, tailscale, runningWithPeer)

	// The approved subnet joins the automatic routes, so the TAILNET rule sends
	// it into this network, and tsnet reaches it through the subnet router.
	require.Eventually(t, func() bool {
		return tailnet.Lookup("Office").MatchAddr(host)
	}, 30*time.Second, 100*time.Millisecond, "routes follow the approved subnet")
	require.False(t, tailnet.Lookup("Office").MatchAddr(netip.MustParseAddr("198.51.101.1")))
	matched, adapter := RC.NewTailnet("Office", "Office").Match(&C.Metadata{DstIP: host}, C.RuleMatchHelper{})
	require.True(t, matched)
	require.Equal(t, "Office", adapter)
	requireTCPEcho(t, ctx, tailscale, &C.Metadata{NetWork: C.TCP, DstIP: host, DstPort: 8080})

	// This tailnet has no global nameserver, so its DNS cannot answer a public
	// name that points into the subnet: the rules' address is dialed instead,
	// and without one the local answer is used.
	requireTCPEcho(t, ctx, tailscale, &C.Metadata{NetWork: C.TCP, Host: "nas.fixture.invalid", DstIP: host, DstPort: 8080})
	previous := resolver.DirectHostResolver.Load()
	resolver.DirectHostResolver.Store(fixtureLocalResolver{"nas.fixture.invalid": host})
	t.Cleanup(func() { resolver.DirectHostResolver.Store(previous) })
	requireTCPEcho(t, ctx, tailscale, &C.Metadata{NetWork: C.TCP, Host: "nas.fixture.invalid", DstPort: 8080})
	udp := &C.Metadata{NetWork: C.UDP, Host: "nas.fixture.invalid", DstPort: 8080}
	require.NoError(t, tailscale.ResolveUDP(ctx, udp))
	require.Equal(t, host, udp.DstIP)
}

type fixtureLocalResolver map[string]netip.Addr

func (r fixtureLocalResolver) lookup(host string) ([]netip.Addr, error) {
	if addr, ok := r[host]; ok {
		return []netip.Addr{addr}, nil
	}
	return nil, resolver.ErrIPNotFound
}

func (r fixtureLocalResolver) LookupIP(_ context.Context, host string) ([]netip.Addr, error) {
	return r.lookup(host)
}

func (r fixtureLocalResolver) LookupIPv4(_ context.Context, host string) ([]netip.Addr, error) {
	return r.lookup(host)
}

func (r fixtureLocalResolver) LookupIPv6(context.Context, string) ([]netip.Addr, error) {
	return nil, resolver.ErrIPNotFound
}

func (fixtureLocalResolver) ResolveECH(context.Context, string) ([]byte, error) { return nil, nil }

func (fixtureLocalResolver) ExchangeContext(context.Context, *D.Msg) (*D.Msg, error) {
	return nil, resolver.ErrIPNotFound
}

func (fixtureLocalResolver) Invalid() bool    { return true }
func (fixtureLocalResolver) ClearCache()      {}
func (fixtureLocalResolver) ResetConnection() {}

// With UDP blocked, every netcheck probes DERP over HTTPS. A probe whose TLS
// handshake fails must close its socket: nothing else ever will, since the
// system dialer keeps it reachable for the session's lifetime.
func TestTailscaleFixtureNetcheckClosesFailedProbes(t *testing.T) {
	const authKey = "tskey-auth-fixture"
	fixture := startTailscaleFixture(t, "-auth-key", authKey, "-failed-probes")
	readCounts := func(check require.TestingT) (counts struct{ Accepted, Open int64 }) {
		response, err := http.Get(fixture.Admin + "/failed-probes")
		require.NoError(check, err)
		defer response.Body.Close()
		require.Equal(check, http.StatusOK, response.StatusCode)
		require.NoError(check, json.NewDecoder(response.Body).Decode(&counts))
		return counts
	}
	require.Zero(t, readCounts(t).Accepted, "the fixture must not probe its own listener")
	useTailscaleHome(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	tailscale, err := NewTailscale(TailscaleOption{
		Name:              "Probes",
		ControlURL:        fixture.Control,
		StateDir:          "tailscale-networks/probes",
		Hostname:          "flclash",
		MagicDNSShortName: new(true),
		AuthKey:           authKey,
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = tailscale.Close()
		tailscaleSessions.forget(tailscale.option.StateDir)
	})
	tailscale.Warm()
	waitTailscaleStatus(t, ctx, tailscale, func(status *TailscaleStatus) bool { return status.State == "Running" })
	require.EventuallyWithT(t, func(check *assert.CollectT) {
		counts := readCounts(check)
		require.Positive(check, counts.Accepted, "no client probe reached the listener")
		require.Zero(check, counts.Open, "accepted %d client probes", counts.Accepted)
	}, 60*time.Second, 200*time.Millisecond)
}

func TestTailscaleFixtureAuthKeyAfterInteractiveStart(t *testing.T) {
	const authKey = "tskey-auth-fixture"
	fixture := startTailscaleFixture(t, "-auth-key", authKey)
	useTailscaleHome(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	peer := netip.MustParseAddr(fixture.Peer4)

	// A session started without the key, for example by a delay test, is
	// replaced so that the key reaches control.
	office := newFixtureTailscale(t, fixture, "Office", "tailscale-networks/key")
	require.NoError(t, office.Login(ctx, ""))
	waitTailscaleStatus(t, ctx, office, func(status *TailscaleStatus) bool {
		return slices.ContainsFunc(status.Health, func(message string) bool {
			return strings.Contains(message, "invalid authkey")
		})
	})
	require.NoError(t, office.Login(ctx, authKey))
	waitTailscaleStatus(t, ctx, office, runningWithPeer)
	requireTCPEcho(t, ctx, office, &C.Metadata{NetWork: C.TCP, DstIP: peer, DstPort: 8080})
}
