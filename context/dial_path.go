package context

import (
	"context"
	"errors"
	"time"

	C "github.com/metacubex/mihomo/constant"
)

// DialPath follows synchronous group selection only. The leaf and any nested
// transport dialers get the original context, never the mutable trace.
type DialPath struct {
	context.Context
	meta             *C.Metadata
	path             []C.Proxy
	complete         bool
	started, attempt time.Time
}

func groupProxy(p C.Proxy) bool {
	switch p.Type() {
	case C.Selector, C.URLTest, C.Fallback, C.LoadBalance:
		return true
	}
	return false
}

func NewDialPath(p C.Proxy, meta *C.Metadata) *DialPath {
	if meta.Type == C.INNER || meta.NetWork != C.TCP || !groupProxy(p) {
		return nil
	}
	return &DialPath{meta: meta, started: time.Now(), path: make([]C.Proxy, 0, 4)}
}

func (d *DialPath) Attempt(ctx context.Context) context.Context {
	if d == nil {
		return ctx
	}
	d.Context = ctx
	d.path = d.path[:0]
	d.complete = false
	d.attempt = time.Now()
	return d
}

func (d *DialPath) Visit(meta *C.Metadata, p C.Proxy) context.Context {
	if d.meta != meta || len(d.path) >= 16 {
		return d.Context
	}
	d.path = append(d.path, p)
	if groupProxy(p) {
		return d
	}
	d.complete = true
	return d.Context
}

func (d *DialPath) ExcludeLocalWait(elapsed time.Duration) {
	if d != nil {
		d.attempt = d.attempt.Add(elapsed)
	}
}

type DialObserver func(meta *C.Metadata, path []C.Proxy, started time.Time, elapsed time.Duration, success bool)

func (d *DialPath) Finish(meta *C.Metadata, conn C.Conn, err error, observe DialObserver) []C.Proxy {
	if d == nil {
		return nil
	}
	if !d.complete || len(d.path) < 2 {
		if err != nil && len(d.path) > 0 {
			return d.path[:1]
		}
		return nil
	}
	if err == nil {
		if conn == nil {
			return nil
		}
		chains := conn.Chains()
		if len(chains) != len(d.path) {
			return nil
		}
		for i, p := range d.path {
			if p.Name() != chains[len(chains)-1-i] {
				return nil
			}
		}
	}
	if observe != nil && !errors.Is(err, context.Canceled) {
		observe(meta, d.path, d.started, time.Since(d.attempt), err == nil)
	}
	return d.path
}
