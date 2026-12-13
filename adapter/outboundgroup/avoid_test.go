package outboundgroup

import (
	"fmt"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	C "github.com/metacubex/mihomo/constant"
	"github.com/stretchr/testify/require"
)

func TestAvoidPreservesPinsAndSoftFallback(t *testing.T) {
	first := newEfficiencyProxy("a", true, 1)
	second := newEfficiencyProxy("b", true, 45)
	dead := newEfficiencyProxy("dead", false, 1)
	u, _ := efficiencyGroup(t, 100, first, second, dead)
	f := fallbackSwitchGroup(t, first, second, dead)
	for _, g := range []interface {
		C.ProxyAdapter
		Now() string
		Set(string) error
	}{u, f} {
		require.NoError(t, g.Set("a"))
		require.Equal(t, "a", g.Now())
		require.True(t, AvoidUntil(g, "a", -1))
		require.Equal(t, "b", g.Now())
		require.True(t, AvoidUntil(g, "b", -1))
		require.Equal(t, "a", g.Now())
		second.alive.Store(false)
		require.True(t, AvoidUntil(g, "b", 0))
		require.Equal(t, "a", g.Now())
		second.alive.Store(true)
		require.Equal(t, "b", g.Now())
		require.NoError(t, g.Set("a"))
		require.Equal(t, "a", g.Now())
		require.Empty(t, Avoided(g))
	}
}
func TestAvoidExpiryResetsFastCache(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := newEfficiencyProxy("a", true, 4), newEfficiencyProxy("b", true, 20)
		u, _ := efficiencyGroup(t, 0, a, b)
		u.ForceSet("a")
		require.True(t, AvoidUntil(u, "a", time.Now().Add(time.Second).UnixMilli()))
		require.Equal(t, "b", u.Now())
		time.Sleep(time.Second)
		require.Equal(t, "a", u.Now())
		require.Empty(t, Avoided(u))
	})
}
func TestAvoidLoadBalanceDoesNotRemapUnrelatedSessions(t *testing.T) {
	a, b, c := newEfficiencyProxy("a", true, 1), newEfficiencyProxy("b", true, 1), newEfficiencyProxy("c", true, 1)
	u, _ := efficiencyGroup(t, 0, a, b, c)
	u.providers[0] = &fakeProvider{proxies: []C.Proxy{a, b, c}}
	lb := &LoadBalance{GroupBase: u.GroupBase, strategyFn: strategyRoundRobin("probe")}
	require.True(t, AvoidUntil(lb, "a", -1))
	require.Equal(t, "b", lb.Unwrap(nil, true).Name())
	require.Equal(t, "b", lb.Unwrap(nil, true).Name())
	require.Equal(t, "c", lb.Unwrap(nil, true).Name())
	lb.roundRobin = true
	require.Equal(t, "b", lb.Unwrap(nil, true).Name())
	require.Equal(t, "c", lb.Unwrap(nil, true).Name())
	b.alive.Store(false)
	c.alive.Store(false)
	require.Equal(t, "a", lb.Unwrap(nil, true).Name())
}
func TestAvoidConcurrentBounded(t *testing.T) {
	u, _ := efficiencyGroup(t, 0, newEfficiencyProxy("a", true, 1), newEfficiencyProxy("b", true, 2))
	var wg sync.WaitGroup
	for i := range 64 {
		wg.Go(func() {
			AvoidUntil(u, fmt.Sprint(i), -1)
			_ = u.Now()
			delete(Avoided(u), "1")
		})
	}
	wg.Wait()
	require.Len(t, Avoided(u), 32)
	require.True(t, AvoidUntil(u, "", 0))
	require.Empty(t, Avoided(u))
}
