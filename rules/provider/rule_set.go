package provider

import (
	"net/netip"
	"time"

	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/rules/common"
)

type RuleSet struct {
	common.Base
	ruleProviderName string
	adapter          string
	isSrc            bool
	noResolveIP      bool
}

func (rs *RuleSet) IsSourceIP() bool { return rs.isSrc }

// InspectClassical keeps the compiled indexes and evaluates ordinary entries
// through the caller so that missing metadata is not treated as a negative.
func (rs *RuleSet) InspectClassical(provider P.RuleProvider, m C.Metadata, swapped bool, deadline time.Time, check func(C.Rule, *C.Metadata, bool) (bool, bool)) (matched, known bool) {
	strategy, ok := provider.Strategy().(*classicalStrategy)
	if !ok || strategy == nil {
		return false, false
	}
	if rs.isSrc {
		m.SwapSrcDst()
	}
	known = true
	for _, item := range strategy.rules {
		if time.Now().After(deadline) {
			return false, false
		}
		switch r := item.(type) {
		case C.Rule:
			hit, sure := check(r, &m, rs.isSrc || rs.noResolveIP)
			if !sure {
				known = false
				continue
			}
			if hit {
				return true, true
			}
		case *classicalIPRun:
			if (r.source && !m.SrcIP.IsValid()) || (!r.source && swapped && !m.DstIP.IsValid()) {
				known = false
				continue
			}
			if hit, _ := r.Match(&m, C.RuleMatchHelper{}); hit {
				return true, true
			}
		case *classicalDomainRun:
			if hit, _ := r.Match(&m, C.RuleMatchHelper{}); hit {
				return true, true
			}
		default:
			known = false
		}
	}
	return false, known
}

func (rs *RuleSet) RuleType() C.RuleType {
	return C.RuleSet
}

func (rs *RuleSet) Match(metadata *C.Metadata, helper C.RuleMatchHelper) (bool, string) {
	if provider, ok := rs.getProvider(); ok {
		if rs.isSrc {
			metadata.SwapSrcDst()
			defer metadata.SwapSrcDst()

			helper.ResolveIP = nil // src mode should not resolve ip
		} else if rs.noResolveIP {
			helper.ResolveIP = nil
		}
		return provider.Match(metadata, helper), rs.adapter
	}
	return false, ""
}

// MatchDomain implements C.DomainMatcher
func (rs *RuleSet) MatchDomain(domain string) bool {
	ok, _ := rs.Match(&C.Metadata{Host: domain}, C.RuleMatchHelper{})
	return ok
}

// MatchIp implements C.IpMatcher
func (rs *RuleSet) MatchIp(ip netip.Addr) bool {
	ok, _ := rs.Match(&C.Metadata{DstIP: ip}, C.RuleMatchHelper{})
	return ok
}

func (rs *RuleSet) Adapter() string {
	return rs.adapter
}

func (rs *RuleSet) Payload() string {
	return rs.ruleProviderName
}

func (rs *RuleSet) ProviderNames() []string {
	return []string{rs.ruleProviderName}
}

func (rs *RuleSet) getProvider() (P.RuleProvider, bool) {
	pp, ok := tunnel.RuleProviders()[rs.ruleProviderName]
	return pp, ok
}

func NewRuleSet(ruleProviderName string, adapter string, isSrc bool, noResolveIP bool) (*RuleSet, error) {
	rs := &RuleSet{
		Base:             common.Base{},
		ruleProviderName: ruleProviderName,
		adapter:          adapter,
		isSrc:            isSrc,
		noResolveIP:      noResolveIP,
	}
	return rs, nil
}

var _ C.Rule = (*RuleSet)(nil)
