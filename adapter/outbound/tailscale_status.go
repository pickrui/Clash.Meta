package outbound

import (
	"context"
	"errors"
	"net"
	"net/netip"

	C "github.com/metacubex/mihomo/constant"
)

// TailscaleIdle is reported while no session has been started for an outbound.
const TailscaleIdle = "Idle"

var (
	errTailscaleClosed     = errors.New("tailscale outbound closed")
	errTailscaleSuperseded = errors.New("tailscale state-dir is used by a newer outbound")
	errTailscaleRemoved    = errors.New("tailscale network was removed")
	errTailscaleRetired    = errors.New("tailscale session restarted")
	errTailscaleNotRunning = errors.New("tailscale network is not running")
	errTailscaleNeedsLogin = errors.New("tailscale network needs login")
)

type TailscaleEchoError struct {
	Type, Code byte
	MTU        uint16
}

func (*TailscaleEchoError) Error() string { return "tailnet peer reported an echo error" }

type TailscaleAccess struct {
	Echo             bool     `json:"echo,omitempty"`
	Passthrough      bool     `json:"peer-passthrough,omitempty"`
	PassthroughPorts string   `json:"peer-passthrough-ports,omitempty"`
	Ticket           string   `json:"ticket,omitempty"`
	Sources          []string `json:"sources"`
	Ports            []uint16 `json:"ports"`
	Routes           []string `json:"routes"`
	Exit             bool     `json:"exit"`
}

type TailscaleTun struct {
	Target  func(peer netip.Addr, service, remote uint16) (netip.Addr, uint64)
	Deliver func(epoch, token uint64, packet []byte) bool
}

type TailscaleAccessHost struct {
	Tun            *TailscaleTun
	DialForward    func(context.Context, string, string) (net.Conn, error)
	Blocked        []uint16
	PortReserved   func(uint16) bool
	ForwardVersion func() (epoch, version uint64, running bool)
	AllowService   func(context.Context, netip.AddrPort, netip.AddrPort, bool) bool
	AllowForward   func(context.Context, netip.AddrPort, netip.AddrPort, bool) bool
	Lookup         func(context.Context, string, bool) ([]netip.Addr, error)
}

// TailscaleStatus is the credential-free view of one outbound's session.
type TailscaleStatus struct {
	PassthroughExpired   bool             `json:"-"`
	PassthroughAvailable bool             `json:"passthroughAvailable,omitempty"`
	PeerDNSUnavailable   bool             `json:"peerDnsUnavailable,omitempty"`
	AccessTicket         string           `json:"accessTicket,omitempty"`
	Access               *TailscaleAccess `json:"access,omitempty"`
	ApprovedRoutes       []string         `json:"approvedRoutes,omitempty"`
	ExitApproved         bool             `json:"exitApproved,omitempty"`
	ListenPort           uint16           `json:"listenPort,omitempty"`
	ListenPort6          uint16           `json:"listenPort6,omitempty"`
	// State is an ipn.State name, or TailscaleIdle before the session starts.
	State          string            `json:"state"`
	AuthURL        string            `json:"authUrl,omitempty"`
	Error          string            `json:"error,omitempty"`
	Tailnet        string            `json:"tailnet,omitempty"`
	MagicDNSSuffix string            `json:"magicDnsSuffix,omitempty"`
	AcceptRoutes   bool              `json:"acceptRoutes,omitempty"`
	KeyExpired     bool              `json:"keyExpired,omitempty"`
	Health         []string          `json:"health,omitempty"`
	Self           *TailscaleDevice  `json:"self,omitempty"`
	Peers          []TailscaleDevice `json:"peers"`
}

type TailscalePing struct {
	Millis   float64 `json:"millis,omitempty"`
	Path     string  `json:"path,omitempty"`
	Region   string  `json:"region,omitempty"`
	TimedOut bool    `json:"timedOut,omitempty"`
}

type TailscaleDevice struct {
	Rx             int64    `json:"rx,omitempty"`
	Tx             int64    `json:"tx,omitempty"`
	Ticket         string   `json:"ticket,omitempty"`
	LastTCP        int64    `json:"lastTcp,omitempty"`
	LastHandshake  int64    `json:"lastHandshake,omitempty"`
	PrimaryRoutes  []string `json:"primaryRoutes,omitempty"`
	PeerRelay      bool     `json:"peerRelay,omitempty"`
	Expired        bool     `json:"expired,omitempty"`
	Name           string   `json:"name"`
	HostName       string   `json:"hostName,omitempty"`
	OS             string   `json:"os,omitempty"`
	Addresses      []string `json:"addresses"`
	Online         bool     `json:"online"`
	Direct         bool     `json:"direct,omitempty"`
	Relay          string   `json:"relay,omitempty"`
	ExitNodeOption bool     `json:"exitNodeOption,omitempty"`
	ExitNode       bool     `json:"exitNode,omitempty"`
}

// AsTailscale returns the Tailscale outbound behind a parsed proxy.
func AsTailscale(proxy C.Proxy) (*Tailscale, bool) {
	if proxy == nil {
		return nil, false
	}
	adapter := proxy.Adapter()
	if wrapper, ok := adapter.(*autoCloseProxyAdapter); ok {
		adapter = wrapper.ProxyAdapter
	}
	tailscale, ok := adapter.(*Tailscale)
	return tailscale, ok
}

var TailscaleExitChanged func()
