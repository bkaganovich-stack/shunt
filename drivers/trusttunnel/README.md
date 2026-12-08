# trusttunnel

TrustTunnel to the own cascade's entry (Riga). `socks`: the client listens on
the namespace's loopback (127.0.0.1:1085) and the bridge exposes it on
192.168.244.10:1084, the address it has had since it was added.

What the user supplies: the endpoint export from the cascade server,
`trusttunnel_endpoint vpn.toml hosts.toml -c <user> -f toml`, kept as
`/opt/shunt/config/egress/trusttunnel/endpoint.toml`; optionally the protocol
(http3 by default, http2) and anti-DPI, in the egress settings.

The adapter runs the vendor's setup wizard on the export and rewrites its
output for SOCKS-only use (`egress_config.tt_client`), resolving the endpoint
over DoH since the namespace has no resolver.

Its bridge also carries the `warptt` port: WARP's second road to the relay
in Miami, used by AmneziaWG's WARP port when AmneziaWG is down.
