package outboundgroup

import (
	"maps"
	"sync/atomic"
	"time"

	C "github.com/metacubex/mihomo/constant"
)

type avoidance struct{ state atomic.Pointer[avoidSnapshot] }
type avoidSnapshot struct {
	until map[string]int64
	next  int64
}

func newAvoidSnapshot(values map[string]int64, now int64) *avoidSnapshot {
	s := avoidSnapshot{until: values}
	for name, end := range values {
		if end < 0 {
			continue
		}
		if end <= now {
			delete(values, name)
		} else if s.next == 0 || end < s.next {
			s.next = end
		}
	}
	if len(values) == 0 {
		return nil
	}
	return &s
}

func (a *avoidance) update(name string, until int64) bool {
	for {
		old := a.state.Load()
		if old == nil && until == 0 {
			return true
		}
		next := make(map[string]int64)
		if old != nil && name != "" {
			maps.Copy(next, old.until)
		}
		if name != "" {
			next[name] = until
		}
		current := newAvoidSnapshot(next, time.Now().UnixMilli())
		if len(next) > 32 {
			return false
		}
		if a.state.CompareAndSwap(old, current) {
			return true
		}
	}
}

func (a *avoidance) live(reset func()) map[string]int64 {
	for {
		s := a.state.Load()
		if s == nil {
			return nil
		}
		if s.next == 0 || time.Now().UnixMilli() < s.next {
			return s.until
		}
		if a.state.CompareAndSwap(s, newAvoidSnapshot(maps.Clone(s.until), time.Now().UnixMilli())) && reset != nil {
			reset()
		}
	}
}

// Keep the original selection algorithm if every remaining member is down.
func (a *avoidance) candidates(all []C.Proxy, url string) []C.Proxy {
	avoid := a.live(nil)
	if len(avoid) == 0 {
		return all
	}
	var ready bool
	filtered := make([]C.Proxy, 0, len(all))
	for _, proxy := range all {
		if avoid[proxy.Name()] != 0 {
			continue
		}
		ready = ready || proxy.AliveForTestUrl(url)
		filtered = append(filtered, proxy)
	}
	if ready {
		return filtered
	}
	return all
}

func avoidanceFor(p C.ProxyAdapter) (*avoidance, func()) {
	switch v := p.(type) {
	case *URLTest:
		return &v.avoid, v.ResetSelection
	case *Fallback:
		return &v.avoid, nil
	case *LoadBalance:
		return &v.avoid, nil
	}
	return nil, nil
}

// AvoidUntil uses -1 for the listener session and zero to remove an entry.
func AvoidUntil(p C.ProxyAdapter, name string, until int64) bool {
	state, reset := avoidanceFor(p)
	if state == nil || until < -1 || name == "" && until != 0 || !state.update(name, until) {
		return false
	}
	if reset != nil {
		reset()
	}
	return true
}

func Avoided(p C.ProxyAdapter) map[string]int64 {
	state, reset := avoidanceFor(p)
	if state == nil {
		return nil
	}
	return maps.Clone(state.live(reset))
}
