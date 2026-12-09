# openvpn

A generic OpenVPN client, for any provider that gives out a `.ovpn` file. It
is the first driver added after the existing four (step 6 of the
egress-drivers plan): only this directory, with no change to the runner or
the web interface.

`tun`, `routing: runner`. The adapter runs first, in the namespace. It reads
the user's `.ovpn` and writes `client.ovpn` to the run directory:

- every `remote` (also inside `<connection>` blocks) is pinned to its IPv4
  address, looked up over DoH, because the namespace has no resolver. The
  addresses go to the runner as `ENDPOINTS`, which routes them via the veth;
- what the runner or the sandbox owns is dropped: `dev`, routes,
  `redirect-gateway`, `dhcp-option`, scripts and `script-security`, plugins,
  management, logs, `user`/`group`/`chroot`, `verb`;
- what cannot work is refused in one line: TAP, certificates or keys in files
  of their own (they must be inline, `<ca>…</ca>`), `config` includes, a
  server that asks for a login when none is given.

The client is `/usr/sbin/openvpn` from the `openvpn` package. Shunt does not
install it, and until it is installed the driver does not start (`component`).
It runs as the driver's own dynamic user with `CAP_NET_ADMIN` and
`/dev/net/tun` only. The command line fixes the device (`ovpn0`, TUN),
`--route-noexec` and `--script-security 1`. The adapter adds `persist-tun`,
because the runner sets the default route on `ovpn0` once and OpenVPN may not
set it again. It also adds `disable-dco`, because the sandbox cannot load the
kernel's ovpn module; `ignore-unknown-option` lets OpenVPN 2.5 skip it. OpenVPN sets the interface address
the server pushes. The runner brings `ovpn0` up, applies the MTU if one is
set, and points the namespace's default route at it. The bridge exposes it on
the driver's slot (`192.168.244.<4n+2>:<1090+n>`), as for any driver.

What the user supplies, on **VPN servers**:

- **Configuration file (.ovpn)** — required, kept root-only in
  `/opt/shunt/config/egress/openvpn/ovpn`;
- **Username** and **Password** — only if the server asks for them
  (`auth-user-pass`). They are written to a file that only the client's user
  can read, for the client's lifetime. A login on the page replaces an inline
  `<auth-user-pass>` in the file;
- **MTU** — optional.
