//go:build with_gvisor && !no_tailscale

package outbound

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"

	C "github.com/metacubex/mihomo/constant"

	"github.com/metacubex/tailscale/ipn"
)

var HostTailscaleControl func(context.Context, string, string, string) (net.Conn, error)

var (
	errTailscaleControlLoop = errors.New("tailscale control traffic cannot route through a tailnet")
	errTailscaleControlSelf = errors.New("tailscale control server lies in its own routes")
)

// Control and DERP can share a host, port and IP. The caller selects the route before DNS.
type controlScopeKey struct{}

type tailscaleControlRoute struct {
	dir, sessionKey string
	host            string
	rules           C.RuleDialer
	hostDial        func(context.Context, string, string, string) (net.Conn, error)
	proxies         interface{ Proxies() map[string]C.Proxy }
	system          C.Dialer
}

func (t *Tailscale) OwnsControl(ctx context.Context, root string) bool {
	r, ok := ctx.Value(controlScopeKey{}).(*tailscaleControlRoute)
	return ok && r.dir == t.option.StateDir && r.sessionKey == t.sessionKey &&
		t.MatchesNetwork(filepath.Join(root, filepath.Base(r.dir)), t.option.ControlURL)
}

func newTailscaleControlRoute(option TailscaleOption, system C.Dialer) *tailscaleControlRoute {
	route := &tailscaleControlRoute{system: system}
	// An explicit dialer or egress keeps all of the network's traffic on it.
	if option.DialerProxy == "" && option.DialerForAPI == nil && option.Interface == "" && option.RoutingMark == 0 {
		route.hostDial = HostTailscaleControl
		route.rules, _ = option.NewTunnel().(C.RuleDialer)
		route.proxies, _ = option.NewTunnel().(interface{ Proxies() map[string]C.Proxy })
	}
	controlURL := option.ControlURL
	if controlURL == "" {
		controlURL = ipn.DefaultControlURL
	}
	if u, err := url.Parse(controlURL); err == nil {
		route.host = strings.ToLower(u.Hostname())
	}
	if _, err := netip.ParseAddr(route.host); err == nil {
		route.host = ""
	}
	return route
}

func (r *tailscaleControlRoute) destination(address string) *C.Metadata {
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return nil
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil {
		return nil
	}
	metadata := &C.Metadata{Host: r.host, DstPort: uint16(port)}
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		metadata.DstIP = addr
		return metadata
	}
	metadata.Host = strings.TrimSuffix(host, ".")
	return metadata
}

func (r *tailscaleControlRoute) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	var metadata *C.Metadata
	if (r.rules != nil || r.hostDial != nil) && strings.HasPrefix(network, "tcp") {
		metadata = r.destination(address)
	}
	if metadata == nil {
		return r.system.DialContext(ctx, network, address)
	}
	if r.hostDial != nil {
		return r.hostDial(context.WithValue(ctx, controlScopeKey{}, r), network, address, metadata.Host)
	}
	conn, err := r.rules.DialTCPByRules(ctx, metadata, func(proxy C.Proxy, rule C.Rule) error {
		if !r.reachesTailnet(proxy, metadata) {
			return nil
		}
		// tailscaled reaches control outside the routes it learns from
		// control, so only an explicit rule into a tailnet is refused.
		if rule != nil && rule.RuleType() == C.Tailnet {
			return errTailscaleControlSelf
		}
		return errTailscaleControlLoop
	})
	if errors.Is(err, errTailscaleControlSelf) {
		return r.system.DialContext(ctx, network, address)
	}
	if err != nil {
		return nil, err
	}
	return conn, nil
}

// reachesTailnet follows group selections and dialer-proxy hops, which a
// chain through a tailnet takes.
func (r *tailscaleControlRoute) reachesTailnet(proxy C.Proxy, metadata *C.Metadata) bool {
	var proxies map[string]C.Proxy
	if r.proxies != nil {
		proxies = r.proxies.Proxies()
	}
	pending := []C.Proxy{proxy}
	for hops := 0; len(pending) > 0 && hops < 64; hops++ {
		adapter := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		for ; adapter != nil; adapter = adapter.Unwrap(metadata, false) {
			if adapter.Type() == C.Tailscale {
				return true
			}
			if dialer, ok := proxies[adapter.ProxyInfo().DialerProxy]; ok {
				pending = append(pending, dialer)
			}
		}
	}
	return false
}
