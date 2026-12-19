// Command fixture runs the official Tailscale test control server, DERP and
// STUN servers and an optional tsnet peer, so the tailscale outbound can be exercised
// without an account. It is a separate process because tailscale.com and the
// metacubex fork publish the same expvar names and cannot share a binary.
//
// It prints one JSON line describing the tailnet, then runs until stdin closes.
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"flag"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strconv"
	"sync/atomic"

	"tailscale.com/derp/derpserver"
	"tailscale.com/ipn"
	"tailscale.com/ipn/store/mem"
	"tailscale.com/net/netns"
	"tailscale.com/net/stunserver"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
)

const (
	magicDNSSuffix = "tail-scale.ts.net"
	echoPort       = 8080
)

type description struct {
	Control string `json:"control"`
	Admin   string `json:"admin"`
	Peer4   string `json:"peer4"`
	Peer6   string `json:"peer6"`
	Suffix  string `json:"suffix"`
}

func main() {
	requireAuth := flag.Bool("require-auth", false, "require interactive login")
	authKey := flag.String("auth-key", "", "require this auth key")
	ipsecACL := flag.Bool("ipsec-acl", false, "include native ESP and AH in the test control ACL")
	allOnline := flag.Bool("all-online", false, "publish online status for exit selection tests")
	subnet := flag.String("subnet", "", "approve this subnet route on the peer and echo TCP on its first host")
	failedProbes := flag.Bool("failed-probes", false, "leave STUN unanswered and add a DERP region that fails every TLS handshake")
	noPeer := flag.Bool("no-peer", false, "run a healthy relay without a reference node")
	flag.Parse()
	if *ipsecACL {
		// testcontrol copies this rule when building each map in this fixture process.
		tailcfg.FilterAllowAll[0].IPProto = []int{1, 6, 17, 50, 51, 58}
	}
	netns.SetEnabled(false)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	derpMap := runDERPAndSTUN(ctx)
	var probes *failingDERP
	if *failedProbes {
		probes = addFailingDERP(ctx, derpMap)
	}
	control := &testcontrol.Server{
		AllOnline:      *allOnline,
		DERPMap:        derpMap,
		DNSConfig:      &tailcfg.DNSConfig{Proxied: true},
		MagicDNSDomain: magicDNSSuffix,
		RequireAuth:    *requireAuth,
		RequireAuthKey: *authKey,
		Logf:           logger.Discard,
	}
	control.HTTPTestServer = httptest.NewServer(control)
	defer control.HTTPTestServer.Close()
	if probes != nil || *noPeer {
		// A reference peer would send its own probes to the counted listener.
		serveFixture(control, probes, description{})
		return
	}

	peer := &tsnet.Server{
		Dir:        must(os.MkdirTemp("", "tailscale-fixture-")),
		ControlURL: control.HTTPTestServer.URL,
		Hostname:   "nas",
		AuthKey:    *authKey,
		Store:      new(mem.Store),
		Ephemeral:  true,
		Logf:       logger.Discard,
	}
	defer os.RemoveAll(peer.Dir)
	defer peer.Close()
	must(0, peer.Start())
	go completePeerLogin(ctx, peer, control)
	status := must(peer.Up(ctx))
	peer4, peer6 := status.TailscaleIPs[0], status.TailscaleIPs[len(status.TailscaleIPs)-1]
	serveTCPEcho(must(peer.Listen("tcp", ":"+strconv.Itoa(echoPort))))
	serveUDPEcho(must(peer.ListenPacket("udp", netip.AddrPortFrom(peer4, echoPort).String())))
	if *subnet != "" {
		// The peer advertises the route, as `tailscale set --advertise-routes`
		// does, and control approves it for every node's network map.
		route := netip.MustParsePrefix(*subnet)
		lc := must(peer.LocalClient())
		must(lc.EditPrefs(ctx, &ipn.MaskedPrefs{
			Prefs:              ipn.Prefs{AdvertiseRoutes: []netip.Prefix{route}},
			AdvertiseRoutesSet: true,
		}))
		control.SetSubnetRoutes(status.Self.PublicKey, []netip.Prefix{route})
		// A host behind the router. tsnet answers flows to routed addresses
		// through a fallback handler; a listener on such an address accepts
		// but never delivers its replies.
		host := netip.AddrPortFrom(route.Masked().Addr().Next(), echoPort)
		peer.RegisterFallbackTCPHandler(func(_, dst netip.AddrPort) (func(net.Conn), bool) {
			if dst != host {
				return nil, false
			}
			return func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}, true
		})
	}

	serveFixture(control, nil, description{Peer4: peer4.String(), Peer6: peer6.String()})
}

func serveFixture(control *testcontrol.Server, probes *failingDERP, info description) {
	admin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/complete-auth":
			if !control.CompleteAuth(r.URL.Query().Get("url")) {
				http.Error(w, "unknown auth URL", http.StatusNotFound)
			}
		case "/routes":
			var pub key.NodePublic
			if err := pub.UnmarshalText([]byte(r.URL.Query().Get("key"))); err != nil {
				http.Error(w, "bad fixture key", http.StatusBadRequest)
				return
			}
			var routes []netip.Prefix
			for _, v := range r.URL.Query()["route"] {
				p, err := netip.ParsePrefix(v)
				if err != nil {
					http.Error(w, "bad route", http.StatusBadRequest)
					return
				}
				routes = append(routes, p)
			}
			control.SetSubnetRoutes(pub, routes)
		case "/expire":
			control.SetExpireAllNodes(true)
		case "/failed-probes":
			if probes == nil {
				http.NotFound(w, r)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]int64{"accepted": probes.accepted.Load(), "open": probes.open.Load()})
		default:
			http.NotFound(w, r)
		}
	}))
	defer admin.Close()

	info.Control, info.Admin, info.Suffix = control.HTTPTestServer.URL, admin.URL, magicDNSSuffix
	must(0, json.NewEncoder(os.Stdout).Encode(info))
	_, _ = io.Copy(io.Discard, os.Stdin)
}

// completePeerLogin approves the peer's own interactive login.
func completePeerLogin(ctx context.Context, peer *tsnet.Server, control *testcontrol.Server) {
	lc := must(peer.LocalClient())
	watcher := must(lc.WatchIPNBus(ctx, ipn.NotifyInitialState))
	defer watcher.Close()
	for {
		notify, err := watcher.Next()
		if err != nil {
			return
		}
		if notify.BrowseToURL != nil {
			control.CompleteAuth(*notify.BrowseToURL)
		}
	}
}

func runDERPAndSTUN(ctx context.Context) *tailcfg.DERPMap {
	derp := derpserver.New(key.NewNode(), logger.Discard)
	server := httptest.NewUnstartedServer(derpserver.Handler(derp))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.Config.TLSNextProto = map[string]func(*http.Server, *tls.Conn, http.Handler){}
	server.StartTLS()
	stun := stunserver.New(ctx)
	must(0, stun.Listen("127.0.0.1:0"))
	go func() { _ = stun.Serve() }()
	return &tailcfg.DERPMap{Regions: map[int]*tailcfg.DERPRegion{1: {
		RegionID:   1,
		RegionCode: "test",
		Nodes: []*tailcfg.DERPNode{{
			Name:             "t1",
			RegionID:         1,
			HostName:         "127.0.0.1",
			IPv4:             "127.0.0.1",
			IPv6:             "none",
			STUNPort:         stun.LocalAddr().(*net.UDPAddr).Port,
			DERPPort:         server.Listener.Addr().(*net.TCPAddr).Port,
			InsecureForTests: true,
			STUNTestIP:       "127.0.0.1",
		}},
	}}}
}

// failingDERP counts the connections a client has not closed yet. A
// connection stays open here until the client closes its socket, which is
// what shows a leak from another process.
type failingDERP struct {
	accepted, open atomic.Int64
}

// addFailingDERP makes netcheck measure DERP over HTTPS, as it does when UDP
// is blocked, against one more region that answers TLS with plain text.
func addFailingDERP(ctx context.Context, derpMap *tailcfg.DERPMap) *failingDERP {
	silent := must(net.ListenPacket("udp4", "127.0.0.1:0"))
	derpMap.Regions[1].Nodes[0].STUNPort = silent.LocalAddr().(*net.UDPAddr).Port
	listener := must(net.Listen("tcp4", "127.0.0.1:0"))
	context.AfterFunc(ctx, func() {
		silent.Close()
		listener.Close()
	})
	probes := new(failingDERP)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			probes.open.Add(1)
			probes.accepted.Add(1)
			go func() {
				defer probes.open.Add(-1)
				defer conn.Close()
				_, _ = conn.Read(make([]byte, 4096))
				_, _ = conn.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
				_, _ = io.Copy(io.Discard, conn)
			}()
		}
	}()
	derpMap.Regions[2] = &tailcfg.DERPRegion{
		RegionID:   2,
		RegionCode: "fail",
		Nodes: []*tailcfg.DERPNode{{
			Name:       "f1",
			RegionID:   2,
			HostName:   "127.0.0.1",
			IPv4:       "127.0.0.1",
			IPv6:       "none",
			STUNPort:   silent.LocalAddr().(*net.UDPAddr).Port,
			DERPPort:   listener.Addr().(*net.TCPAddr).Port,
			STUNTestIP: "127.0.0.1",
		}},
	}
	return probes
}

func serveTCPEcho(listener net.Listener) {
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()
}

func serveUDPEcho(conn net.PacketConn) {
	go func() {
		buffer := make([]byte, 2048)
		for {
			n, addr, err := conn.ReadFrom(buffer)
			if err != nil {
				return
			}
			_, _ = conn.WriteTo(buffer[:n], addr)
		}
	}()
}

func must[T any](value T, err error) T {
	if err != nil {
		log.Fatal(err)
	}
	return value
}
