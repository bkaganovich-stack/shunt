# warptt

A second inbound on TrustTunnel's bridge (192.168.244.10:1086) leading to the
WARP relay on the cascade's exit (10.99.0.2:40001), reached through the
TrustTunnel tunnel. It is not an egress of its own (`internal`): AmneziaWG's
WARP port falls back to it when the relay does not answer through AmneziaWG,
which is why AmneziaWG's fail-closed rules let its bridge reach this address
and port (egress-netns.sh, `TT_NSIP`). Riga lets TrustTunnel reach that one
private address and no other.

The port sniffs the site's name from TLS or HTTP and passes the name on: WARP
then resolves it itself and leaves over IPv6, which Google places in the USA
(its IPv4 pool was placed in Iran on 2026-10-20).
