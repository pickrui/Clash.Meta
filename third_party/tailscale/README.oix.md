# Embedded Tailscale integration

Source: `github.com/metacubex/tailscale v0.0.0-20260821153257-ff0ecd818181`, upstream commit
`ff0ecd81818198276db45f60d6912b4ef518fac4`, module checksum
`h1:hWsSSzuCHe+WvPV1zhoJ8gXTXbp/5nhpPKxtpqgIXu0=`.
The embedded module retains its upstream sources, tests and license with the local adaptations described below.
Both `core/go.mod` and `core/Clash.Meta/go.mod` replace this dependency.

Restricted tsnet sessions bind admission to unique WireGuard host addresses, reserve virtual service ports, and use explicit control and login settings. A mobile network change refreshes direct endpoints and reconnects active DERP sessions. Control and relay dials have separate callbacks even if the control plane and DERP share an address. Local endpoints advertise each family’s actual UDP port.

Another runtime change is in `derp/derphttp/derphttp_client.go`: `DialRegionTLS` closes the
connection when it fails. When STUN gets no answer, netcheck measures every DERP region over
HTTPS through this function. A handshake that fails (reset, EOF, refused certificate) used to
leave the socket open. Upstream Tailscale dials these probes with a plain `net.Dialer`, so a
finalizer eventually reclaims the socket. This fork routes them through `tsdial.Dialer.SystemDial`,
which keeps each connection in `activeSysConns` until it is closed, so the socket stayed open
for the life of the session and grew with every netcheck.

`derp/derphttp/dialregion_close_test.go` is the added regression:

```sh
go test -race -count=1 -run '^TestDialRegionTLSClosesConnOnFailure$' github.com/metacubex/tailscale/derp/derphttp
```

`TestTailscaleFixtureNetcheckClosesFailedProbes` in `adapter/outbound` covers the path end to end.
Retire this local replacement when a compatible upstream release includes the fix.

## ICMP echo

The TUN handler pins the actual route and the authenticated peer. A routed destination may use an approved subnet or a selected exit when the source address belongs unambiguously to that gateway. An overlapping grant to another peer, including an old WireGuard assignment, fails closed. Path discovery uses the gateway’s own address. Echo completion requires the original destination, a fresh wire identifier and sequence, and the full returned payload. An unrelated measurement can leave a selected path valid. Changing the selected member and switching back invalidates the old request.

Incoming requests require the separate, local **Respond to ping** grant, a permitted peer address, an ICMP / ICMPv6 rule for all ports and an allowed local destination. The receiver never delegates a probe to its host operating system.

An IPv6 fragment followed by Destination Options can carry echo or service traffic. The first fragment resolves which reassembly queue owns the tail pieces. A change of authorization or filter clears pending echo pieces. Both directions enforce a five-second request deadline, at most 64 outstanding echoes and independent per-second limits of 32 requests and 128 KiB per network. Requests can retry once within the original deadline and rate limits. Fragments are paced per network and use a fresh IP identifier for each attempt.

## TUN service passthrough

The restricted tsnet integration can consume individually authorized local service packets after WireGuard and input filtering, before the netstack handler. `SendPeerReply` uses the filtered outbound queue and rechecks a queued reply at dequeue. The ordinary loopback handlers still serve authorized ports outside the selection.

Both inbound service access and TUN passthrough default to off. A local grant selects up to 64 distinct service ports (1–65535). An empty passthrough list selects TCP 5900 and UDP 5900–5909 within that grant. A list of individual ports or ranges replaces both defaults. DNS 53, PeerAPI 46152 and protected listeners stay reserved. A listener on another network conflicts only with UDP. An inbound UDP source of 53 cannot establish a passthrough flow.

New TCP SYNs and first UDP packets use the original addresses and ports for service policy. A rejection, including a selected reject group, prevents injection and loopback fallback. Return traffic requires a successful device write and a current grant. Revoked tuples are quarantined for 120 seconds. Network changes invalidate active grants. Aggregated TCP replies respect both the negotiated MSS and the tailnet MTU. Desktop needs automatic routing and an active return path. Android requires installed VPN routes without per-app filtering.

The raw path reassembles IPv4 and IPv6 TCP and UDP fragments before translating addresses. Each direction has a 30-second window, up to 16 datagrams, 128 pieces per datagram (256 with IPv6 extensions before Fragment) and 256 KiB of queued payload per grant. Identical repeats are ignored. Conflicting fragments, overlaps and partial packets from an earlier grant, route or network are discarded. IPv6 accepts up to four 2048-byte variable headers plus the 8-byte fragment header in ordered Hop-by-Hop, Destination Options, inactive Routing (Segments Left zero), Fragment and final Destination Options headers. The first fragment must carry the complete TCP or UDP header. Atomic fragments are independent. Only padding, one aligned Hop-by-Hop Router Alert and skippable options are normalized. The IPv6 payload limit of 65535 includes both sets of extension headers, excluding Fragment. An ordinary UDP payload can therefore be 65527 bytes, or 65495 with 32 bytes of extensions. Jumbo Payload cannot be fragmented and exceeds both the tunnel MTU and the host packet interface. It is rejected without truncation or splitting into separate datagrams. Valid IPv4 padding, Record Route, Timestamp and Router Alert options are checked and removed at the address translation boundary.

IPv4 may carry one exhausted LSRR or SSRR option. Its length must be `3 + 4n` and its pointer exactly one past the end, including length 3 and pointer 4 for an empty list. All fragments must contain the same routing record. The bridge removes the record without using its addresses for delivery or replies. Active routes, duplicate routing records, unknown options and malformed options are rejected.

Port grants cover TCP and UDP only. Native AH and ESP have no service ports. UDP 500 and 4500 and TCP 4500 can carry encapsulated traffic under the same explicit local grants and policies as other ports. The fixture checks byte preservation using synthetic IKE, encapsulated ESP and keepalive data. It does not negotiate IPsec security associations.

Large UDP datagrams retain a single transport checksum. System-bound traffic uses the TUN MTU and replies use the netstack MTU capped at 1280 bytes. An IPv4 packet marked DF is dropped if it cannot fit. The remote implementation and its filters must accept the fragments. A system that drops fragments upstream cannot be repaired by the receiving endpoint.

The outbound fixture `TestTailscaleFixtureRawPorts` uses two peers and a separate gVisor stack in place of the operating system. It checks both UDP directions at 1281 and 8193 payload bytes against a simulated 1500-byte system MTU. The Concord driver tests cover the virtual device, reordering, partial writes and write acknowledgements. A test of a real OS TUN needs an isolated device.
