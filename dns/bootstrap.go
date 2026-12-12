package dns

import (
	"context"
	"net/netip"
	"time"

	"github.com/metacubex/mihomo/component/dialer"
	"github.com/metacubex/mihomo/component/resolver"
)

// NewBootstrapResolver queries fixed IPs directly. A nil system callback
// forbids fallback and gives the fixed servers up to one second.
func NewBootstrapResolver(servers []string, system func() resolver.Resolver) resolver.Resolver {
	r := &Resolver{ipv6: true, cache: Config{}.newCache()}
	for _, server := range servers {
		r.main = append(r.main, newClient(server, "udp", dialer.NetDialerFunc(dialer.DialIPContext)))
	}
	return &bootstrapResolver{Resolver: r, system: system}
}

type bootstrapResolver struct {
	*Resolver
	system func() resolver.Resolver
}

func (b *bootstrapResolver) ClearCache() {
	b.stateMu.Lock()
	b.generation++
	b.Resolver.ClearCache()
	b.stateMu.Unlock()
}

func (b *bootstrapResolver) lookup(ctx context.Context, host string, family int) ([]netip.Addr, error) {
	lookup := func(r resolver.Resolver, ctx context.Context) ([]netip.Addr, error) {
		switch family {
		case 4:
			return r.LookupIPv4(ctx, host)
		case 6:
			return r.LookupIPv6(ctx, host)
		default:
			return r.LookupIP(ctx, host)
		}
	}
	// Reserve time for the system resolver only when it is allowed.
	limit := time.Second
	if deadline, ok := ctx.Deadline(); ok && b.system != nil {
		limit = min(limit, time.Until(deadline)/2)
	}
	primary, cancel := context.WithTimeout(ctx, limit)
	ips, err := lookup(b.Resolver, primary)
	cancel()
	if err == nil && len(ips) != 0 {
		return ips, nil
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err := b.queryContext().Err(); err != nil {
		return nil, err
	}
	if b.system != nil {
		if fallback := b.system(); fallback != nil && fallback != b {
			return lookup(fallback, ctx)
		}
	}
	return ips, err
}

func (b *bootstrapResolver) LookupIP(ctx context.Context, host string) ([]netip.Addr, error) {
	return b.lookup(ctx, host, 0)
}

func (b *bootstrapResolver) LookupIPv4(ctx context.Context, host string) ([]netip.Addr, error) {
	return b.lookup(ctx, host, 4)
}

func (b *bootstrapResolver) LookupIPv6(ctx context.Context, host string) ([]netip.Addr, error) {
	return b.lookup(ctx, host, 6)
}
