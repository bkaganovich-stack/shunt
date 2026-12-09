# fptn

FPTN, the backup egress, as a driver. It was `fptn-egress.sh` under
`shunt-fptn-egress.service`. Its address and port are the same as before,
`192.168.244.2:1082` (slot 0).

- **Client.** The client is `fptn-client-cli` from the vendor's Debian package,
  run through `client`, which passes it the token from the unit's credentials.
  The client takes its own routes (`routing: client`). It adds a route to the
  server through the veth and sets the default through `fptn0`.
- **Root.** The client refuses to run as anything but root (`client.root`). It
  runs as uid 0 with only `CAP_NET_ADMIN` and no `CAP_DAC_OVERRIDE`, on a
  read-only system, with root's secrets hidden: the other drivers' runtime
  directories, the shadow files, ssh keys and the vendor's own token file.
  It writes its log to `/var/log/fptn` (`log_dirs`) and nowhere else.
- **DNS.** The client needs none: every server in the token is an address. The
  old script's DNS proxy on the veth (`fptn-ns-dns`, `doh_proxy_ns.py`) is
  gone. The bridge resolves through the tunnel (`172.20.0.1`).
- **Inputs.**
  - `token` is `/etc/fptn-client/token`, which the servers page writes.
  - `server` is `/opt/shunt/config/fptn-server`.
  - The install links both into `config/egress/fptn/` (`token`, `server`).
  - `bypass` is the client's `--bypass-method`. The default is now
    `obfuscation`: on 2026-12-08 the client's own default
    (`sni-spoofing-yandex-26-4`) got no ServerHello from any server, and
    `obfuscation` connected at once.
- **Enablement.** The unit's enablement follows the `fptn.enabled` setting,
  as the old unit's did.
