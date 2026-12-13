package outboundgroup

import C "github.com/metacubex/mihomo/constant"

// Summary omits the member list and per-node history for paged consumers.
func Summary(proxy C.ProxyAdapter) map[string]any {
	group, ok := proxy.(interface {
		Hidden() bool
		Icon() string
	})
	if !ok {
		return nil
	}
	data := map[string]any{"name": proxy.Name(), "type": proxy.Type().String(), "hidden": group.Hidden(), "icon": group.Icon()}
	if dialer := proxy.ProxyInfo().DialerProxy; dialer != "" {
		data["dialerProxy"] = dialer
	}
	switch p := proxy.(type) {
	case *Selector:
		proxies := p.GetProxies(false)
		overlay := p.Scene()
		base := p.baseProxy(proxies).Name()
		data["now"] = base
		if overlay != "" {
			data["sceneBase"] = base
			for _, member := range proxies {
				if member.Name() == overlay {
					data["now"] = overlay
					break
				}
			}
		}
		if p.testUrl != C.DefaultTestURL {
			data["testUrl"] = p.testUrl
		}
	case *URLTest:
		data["now"], data["fixed"], data["testUrl"] = p.Now(), p.selected.Load(), p.testUrl
	case *Fallback:
		data["now"], data["fixed"], data["testUrl"] = p.Now(), p.selected.Load(), p.testUrl
	case *LoadBalance:
		data["testUrl"] = p.testUrl
	default:
		return nil
	}
	if avoid := Avoided(proxy); len(avoid) > 0 {
		data["avoided"] = avoid
	}
	return data
}
