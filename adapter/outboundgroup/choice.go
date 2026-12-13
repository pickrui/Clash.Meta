package outboundgroup

import (
	"slices"

	C "github.com/metacubex/mihomo/constant"
)

type LatencyChoice struct {
	Delay, Minimum   uint16
	Pinned, Retained bool
}

type Choice struct {
	LatencyChoice
	Selected                       C.Proxy
	Mode, Fixed, TestURL, Strategy string
	Tolerance                      uint16
}

// InspectChoice never advances a balancer, clears an unhealthy pin, or
// computes a fresh fastest node. URL-test reports its last actual pick.
func InspectChoice(proxy C.ProxyAdapter, members []C.Proxy) (Choice, bool) {
	if len(members) == 0 {
		return Choice{}, false
	}
	switch p := proxy.(type) {
	case *Selector:
		if scene := p.Scene(); scene != "" {
			for _, m := range members {
				if m.Name() == scene {
					return Choice{Mode: "scene", Selected: m, TestURL: p.testUrl}, true
				}
			}
		}
		return Choice{Mode: "select", Selected: p.baseProxy(members), TestURL: p.testUrl}, true
	case *URLTest:
		p.fastMu.Lock()
		selected, fixed, decision := p.fastNode, p.selected.Load(), p.decision
		p.fastMu.Unlock()
		if selected != nil && !slices.Contains(members, selected) {
			selected = nil
			decision = LatencyChoice{}
		}
		return Choice{LatencyChoice: decision, Mode: "url-test", Selected: selected, Fixed: fixed, TestURL: p.testUrl, Tolerance: p.tolerance}, true
	case *Fallback:
		selected, fixed, pinned := p.pick(members, false)
		return Choice{Mode: "fallback", Selected: selected, Fixed: fixed, TestURL: p.testUrl, LatencyChoice: LatencyChoice{Pinned: pinned}}, true
	case *LoadBalance:
		algorithm := p.strategy
		if algorithm == "" {
			algorithm = "consistent-hashing"
		}
		return Choice{Mode: "balance", Strategy: algorithm, TestURL: p.testUrl}, true
	}
	return Choice{}, false
}
