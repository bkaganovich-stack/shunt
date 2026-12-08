# warp

Cloudflare WARP on the cascade's exit (Miami), through its relay on the
cascade link (10.99.0.2:40001), as a second inbound on AmneziaWG's bridge:
192.168.244.6:1086. TCP only -- the WARP client's proxy carries no UDP.

The port sniffs the site's name from TLS or HTTP and passes the name on, so
WARP resolves it itself and leaves over IPv6, which Google places in the USA
(its IPv4 pool was placed in Iran on 2026-10-20).

When the relay does not answer through AmneziaWG (an observatory probes it
every 15 s), the balancer takes the same relay through TrustTunnel's WARP port
(`warptt`, 192.168.244.10:1086); AmneziaWG's fail-closed rules let its bridge
reach exactly that address and port.
