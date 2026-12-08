# amnezia

AmneziaWG to the own cascade's entry (Riga). `tun`, `routing: runner`: the
client (userspace amneziawg-go) makes `awg0` in the namespace; the adapter
configures it with `awg setconf`; the runner gives it the address, MTU, the
endpoint route via the veth and the namespace's default route, as
egress-netns.sh's run_amnezia did. The bridge exposes it on
192.168.244.6:1083, the address it has always had.

What the user supplies: the client config the server's awg-add.sh issues
(`/opt/shunt/config/egress/amnezia/awg.conf`); optionally MTU and I1 in the
egress settings.

The client and adapter share `/run/amneziawg`, where amneziawg-go keeps its
UAPI socket; the health monitor reads the handshake age through it.

Its bridge also carries the `warp` port: Cloudflare WARP on the cascade's
exit, falling back to TrustTunnel's WARP port (`warptt`) when the relay does
not answer through this tunnel.
