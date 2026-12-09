# Egress drivers: adding a VPN client without a Shunt release

Status: proposal, 2026-12-08. Nothing here is built yet.

Goal: a new way out of the house — OpenVPN, Tor, another WireGuard flavour, a
dVPN client — is added by describing it, not by writing code into Shunt and
shipping a release. The description is a **driver**: one directory holding a
manifest and, where a client's configuration needs translating, one small
adapter. Shunt does everything else the same way for every driver.

This comes before stage 1 of [component updates](2026-12-07-component-updates.md)
on purpose: that plan's manifest and component store would otherwise be built
around four hard-wired components and rebuilt for drivers right after. With
drivers, "which version is installed, which is upstream, how to install it" are
fields of a driver, and the update pipeline works for any of them.

## Why

Every egress so far has been its own piece of development:

| Egress | What had to be written |
|---|---|
| FPTN | `fptn-egress.sh` (143 lines), its own unit, its own settings keys and API in `main.py` |
| AmneziaWG | `run_amnezia` in `egress-netns.sh`, `split_awg` in `egress_config.py`, a `CATALOG` row, `check_awg` in the health monitor, MTU/I1 parameters in the UI |
| TrustTunnel | `run_trusttunnel`, `tt_client` in `egress_config.py`, a `CATALOG` row |
| WARP | a second bridge inbound on two egresses, a cross-bridge firewall exception, a `CATALOG` row |
| AdGuard VPN | its own unit on the host, its own watchdog (`egress_watchdog.py`) |

Most of that code is the same each time: a namespace, a veth, NAT, a SOCKS
bridge, a fail-closed firewall, a health probe. The fail-closed part is where
mistakes cost the most and where they happened: 2.33.1 closed a bridge that
could open connections to the gateway's own sshd, and 2.33.4 had to reopen the
one path it closed too far (ssh to Riga). One runner, tested once, beats one
hand-written variant per client.

What Shunt already gets right, and this keeps: everything above the egress sees
only a SOCKS address (`egresses.py`: "that uniformity is deliberate"). The
order of egresses, the fallback loop, the probes, xray's outbounds and the
health monitor need no change to learn about a new driver.

## What a driver is

A directory, `drivers/<id>/`:

```
drivers/openvpn/
  driver.json      the manifest (below)
  adapter          optional: turns the user's input into the client's config
  README.md        what the user must supply, in plain words
```

### Kinds

| Kind | The client... | Shunt adds | Examples |
|---|---|---|---|
| `tun` | creates a tunnel interface | the namespace's default route through it (or leaves routing to the client), a SOCKS bridge bound behind it | OpenVPN, WireGuard, AmneziaWG, FPTN, most VPN CLIs |
| `socks` | listens on SOCKS (or HTTP CONNECT) itself | a bridge on the veth address, so every egress is reached the same way | Tor, TrustTunnel (it listens on loopback), AdGuard VPN CLI in SOCKS mode |
| `port` | is a second inbound on another driver's bridge | nothing of its own: it lives and dies with its host driver | WARP over AmneziaWG |

Protocols xray or sing-box speak natively (VLESS, VMess, Trojan, Shadowsocks,
Hysteria2, TUIC) are not drivers: they are already handled as key-based
servers (`egresses.py`, `key-<id>`), which need no client at all. That path
stays as it is.

### The manifest

```json
{
  "id": "openvpn",
  "label": "OpenVPN",
  "kind": "tun",
  "contract": 1,

  "client": {
    "exec": ["{bin}/openvpn", "--config", "{run}/client.ovpn", "--dev", "tun0",
             "--route-noexec", "--script-security", "1"],
    "ready": {"interface": "tun0", "timeout": 30},
    "capabilities": ["CAP_NET_ADMIN"],
    "devices": ["/dev/net/tun"]
  },
  "routing": "runner",
  "endpoints": "adapter",

  "inputs": [
    {"key": "ovpn", "type": "file", "label": "Файл конфигурации (.ovpn)", "secret": true, "required": true},
    {"key": "user", "type": "text", "label": "Логин"},
    {"key": "pass", "type": "password", "label": "Пароль", "secret": true},
    {"key": "mtu",  "type": "int",  "label": "MTU", "default": 1400, "min": 1280, "max": 1500}
  ],

  "health": {"extra": null},

  "component": {
    "name": "openvpn",
    "version": ["{bin}/openvpn", "--version"],
    "version_re": "OpenVPN (\\d+\\.\\d+\\.\\d+)",
    "source": {"kind": "apt", "package": "openvpn"}
  }
}
```

Field by field:

- **`client.exec`** — the command, with placeholders the runner fills in:
  `{bin}` (the component store's `current`), `{cred}` (this driver's own
  input files, handed over by systemd — see **Secrets**), `{run}` (the
  adapter's output, per start). No shell: an argv list.
- **`client.ready`** — what "started" means: an `interface` that exists and is
  up, or a `listen` address that accepts. The runner waits for it before the
  bridge starts, then treats losing it as the egress dying.
- **`client.capabilities`, `client.devices`** — what the client may have. A
  `tun` client needs `CAP_NET_ADMIN` and `/dev/net/tun`; a `socks` client needs
  neither. Nothing else is granted (see **Sandbox**).
- **`routing`** — `runner`: the runner points the namespace's default route at
  the interface and adds the endpoint routes via the veth, as `run_amnezia`
  does now. `client`: the client manages routes inside its namespace itself
  (OpenVPN without `--route-noexec` does). Either way it is the namespace's
  routing table, never the house's.
- **`endpoints`** — where the tunnel's servers are: a fixed list, `adapter`
  (the adapter prints them), or `any` (Tor: thousands of relays). Needed for
  the endpoint routes and for the bridge's one exception (below).
- **`inputs`** — what the user supplies. The interface draws the form from
  this list; `secret` values are written root-only and never returned by the
  API, as with today's `awg.conf`. Types: `text`, `password`, `int`, `bool`,
  `choice`, `file`. Tuned parameters (today's MTU and I1 in
  `settings.egresses.<id>.params`) are inputs too, kept apart from files a
  server issues, as `egress_config.py` does now.
- **`health.extra`** — an optional second liveness signal beyond "SOCKS carries
  a request", e.g. AmneziaWG's handshake age: a command printing seconds since
  the tunnel last heard its server. The health monitor's `check_awg` becomes
  the generic consumer of this.
- **`health.keepalive`** — seconds (60-3600) between requests the watchdog
  sends through the egress while it is switched on, for a client that sends
  nothing while idle. TrustTunnel's asks for 240 (2.34.0~beta12). A port has
  none: it rides its host's connection.
- **`component`** — how stage 1 asks the installed version and where the
  vetted and upstream versions come from (`github` release + asset pattern,
  `apt` package, or `user` — the user uploads the binary and there is nothing
  upstream to ask).

### The adapter

Some clients cannot be started from the user's file as-is. `awg setconf`
rejects the wg-quick keys; the TrustTunnel wizard produces a client that would
take the default route. Today that translation is Python in
`egress_config.py`; for a driver it is the `adapter`:

- input: `{cred}` (this driver's input files, read-only) and the driver's
  inputs as JSON on stdin;
- output: files in `{run}`, and on stdout a few `KEY=value` facts
  (`ADDRESS`, `MTU`, `ENDPOINTS`, `DNS`) the runner uses for routing;
- runs sandboxed like the client, with no network by default. An adapter
  that must configure the client's interface (AmneziaWG's `awg setconf`)
  declares `"adapter": {"in_namespace": true, "capabilities":
  ["CAP_NET_ADMIN"]}` in the manifest and runs after the client, inside the
  namespace, with that capability and nothing more.

`split_awg` and `tt_client` become the adapters of `amnezia` and
`trusttunnel` unchanged; their tests move with them.

## What the runner does for every driver

`egress-run <id> {setup|teardown|status}` replaces `egress-netns.sh` and
`fptn-egress.sh`. Everything in it exists today and is generalised, not new:

1. **Wait** for the WAN's default route and for NTP (`wait_wan`,
   `wait_clock`: the 2026-10-22 power-cut lessons).
2. **Namespace and veth** from an address slot (below); IPv6 off inside.
3. **NAT and forwarding** for the slot; `ip rule` priority 40 `lookup main`
   and 41 `unreachable`, so a namespace never falls through into sing-box's
   table; stale un-NATed flows dropped.
4. **Fail closed.** The bridge runs as an unprivileged uid and may only answer
   over the veth: replies, the driver's declared endpoints, and the `port`
   exceptions another driver declares. Anything else it tries to open through
   the veth is rejected. This is the 2.33.1/2.33.4 rule set, written once.
5. **Adapter, then client**, each as its own unit (below), then wait for
   `ready`.
6. **Routes** when `routing` is `runner`.
7. **Bridge**: xray on the slot's address, SOCKS, `access: none` (the 93k
   journal lines a day lesson).
8. **Health**: losing `ready`, or the client or bridge exiting, stops the
   whole egress and systemd restarts it with the existing backoff.

### Units and sandbox

Today one root shell script runs the client and the bridge under
`ip netns exec` and waits for either to die. Instead, per egress:

```
shunt-egress@<id>.service          oneshot: runner setup/teardown (root)
shunt-egress-client@<id>.service   the client, inside the namespace
shunt-egress-bridge@<id>.service   the bridge, inside the namespace
```

joined with `BindsTo=`/`PartOf=`, so any of them dying takes the others down
and up again together. The client unit is where third-party code runs, so it
gets:

- `NetworkNamespacePath=/run/netns/<id>` (systemd 259 on the gateway has it);
- `DynamicUser=yes` and only the capabilities and devices the manifest names
  (`CapabilityBoundingSet=`, `DeviceAllow=`);
- `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`,
  `NoNewPrivileges=yes`, `RestrictAddressFamilies=AF_INET AF_UNIX AF_NETLINK`;
- `InaccessiblePaths=/opt/shunt/config` — the config tree is not readable at
  all; the driver's own inputs arrive as credentials (below).

So a driver's client cannot read the house's settings, other egresses'
secrets, or the gateway's keys, and cannot reach the host network except
through its own namespace — a real limit, unlike today's root process.

### Secrets

The inputs stay where they are kept today: `/opt/shunt/config/egress/<id>/`,
directory `0700`, files `0600`, root (`main.py` writes them so). A sandboxed
dynamic user cannot read that, and must not be made able to: loosening the
modes would expose every driver's secrets to every other. So the runner hands
each unit only its own driver's files with systemd credentials:

- the adapter and client units get one `LoadCredential=<key>:/opt/shunt/config/egress/<id>/<file>`
  per `file`/`secret` input of their own driver, and the non-file inputs as
  one JSON credential;
- systemd, as root, copies them into the unit's private
  `$CREDENTIALS_DIRECTORY`, readable only by that unit's user and gone when
  the unit stops; `{cred}` is that directory;
- another driver's credentials are never named in this unit, so they are not
  reachable from it even by mistake.

`{run}` is the hand-off between adapter and client: a `RuntimeDirectory=`
(`0700`) owned by the driver's user. Adapter and client units of one driver
share that user (`DynamicUser=yes` with the same `User=shunt-<id>`, which
systemd maps to one uid while either runs), so what the adapter writes there —
AmneziaWG's private key in `setconf.conf`, the TrustTunnel client config — the
client can read and no other driver can. The bridge runs as its own user and
gets no credentials at all.

### Addresses

`192.168.244.0/28` holds exactly four `/30` slots, and all four are spoken for
(FPTN, AmneziaWG, TrustTunnel, one free). It widens to `192.168.244.0/24`:
64 slots. The existing four keep their addresses and ports; new drivers get
the next free slot and SOCKS port `1090 + slot`. The allocation is recorded in
settings, so a driver keeps its address across restarts and xray's outbound
does not change under it. `iptables.sh` (the TPROXY exclusion) and the
runner's `EGRESS_NET` change from `/28` to `/24`; sing-box's `ip_is_private`
bypass already covers it.

### What the rest of Shunt reads

`CATALOG` in `egresses.py` stops being a literal: it is built from the
installed drivers (label, slot address and port, unit, `via` for `port`
kinds).

That alone does not get a new driver into the fallback loop. `order()` makes
the saved order whole only from `DEFAULT_ORDER` and key-based servers, so an
installed driver absent from the saved order would never be a candidate,
never probed and never chosen. So `order()` changes too: the ids it appends
are every installed driver not yet in the saved order, signed ones first in
install order, unsigned ones after them, always at the end and never ahead of
anything the user placed. A newly installed driver is also disabled until the
user enables it on the egress page (`enabled()` already requires a
configuration to exist), so installing one never moves the house's traffic by
itself.

With that, everything else that goes through `egresses.py` — the fallback
loop, the probes, `house_egress()` in the health monitor, profile pins —
picks drivers up with no change.

The interface's egress page lists drivers, draws each one's form from
`inputs`, and shows its state (unit, `ready`, last probe, `health.extra`).

## The four existing egresses as drivers

The contract is right only if the four egresses already running fit it with
no special case. Checked one by one:

| Egress | Kind | How it fits | Gap |
|---|---|---|---|
| AmneziaWG | `tun`, `routing: runner` | client `amneziawg-go awg0`; adapter = `split_awg`, plus `awg setconf` run by the adapter inside the namespace; endpoints from the adapter; `health.extra` = handshake age | the adapter needs the namespace (setconf configures `awg0`): adapters run in the namespace, with `CAP_NET_ADMIN` when the manifest asks for it |
| TrustTunnel | `socks` | client listens on `127.0.0.1:1085` in the namespace; adapter = wizard + `tt_client`; the bridge forwards to it | none |
| FPTN | `tun`, `routing: client` | client takes its own routes inside the namespace; server choice is a `choice` input; its bridge already listens on the veth address unbound, fail-closed by the uid rule, exactly as the runner's bridge does (both attempts at binding failed: no `CAP_NET_RAW` for `SO_BINDTODEVICE`, and the tunnel's scope-link route refuses a bound source — `fptn-egress.sh`) | name resolution: the root-run client reads the namespace's `/etc/netns/fptn/resolv.conf`, served by a DoH proxy on the host veth address (`fptn-ns-dns`), and the bridge resolves through the tunnel (`172.20.0.1`). The manifest gets `dns: {"client": "host-doh", "bridge": "<address>"}` and the runner provides both |
| WARP | `port` on `amnezia` | second inbound with sniffing; fallback to TrustTunnel's WARP port | the fallback crosses bridges: a `port` declares `peers` (driver + port it may reach), and the runner opens exactly those, as `setup` does for WARP today |

**AdGuard VPN is the exception, and stays one for now.** It runs on the host,
not in a namespace, as its own user (`agvpn`, uid 994, whose uid range also
carries the gateway's direct-route rules), with its own watchdog. Moving it
into a namespace is possible — in SOCKS mode it needs no tunnel interface —
but it touches the direct-uid routing and the watchdog, and it is the egress
the house falls back to when the cascade is down. It is migrated last, as its
own step, or left as a built-in.

## Trust

A driver's client runs third-party code, and its adapter runs code too. So:

- **Drivers shipped with Shunt** (the four above, and any added to the repo)
  are covered by the package's signature, like the rest of `/opt/shunt`.
- **Drivers added later without a release** come from the same signed
  manifest as component updates (`ssh-keygen -Y verify`, the same key): the
  manifest lists driver archives with their sha256, and the gateway installs
  only what it names. This is how a new client ships without a Shunt release.
- **A user's own driver**, unsigned, can be installed only with an explicit
  "untrusted driver" switch, is marked so everywhere it appears, and is
  never placed first in the order automatically.
- **Binaries the user must bring** (commercial clients whose licence forbids
  redistribution) use `source: user`: the user uploads the file, its sha256 is
  shown and recorded, and updates are the user's to do.

The sandbox (above) is what makes the unsigned case tolerable at all; the
signature is what makes the signed case trustworthy. Neither replaces the
other.

## What will still not fit

Better to say now than discover later:

- **GUI-only clients** (OpenVPN Connect, most commercial apps): no headless
  mode, nothing to run. Where the service also offers standard configs
  (`.ovpn`, WireGuard), those go through the generic `openvpn` or `wireguard`
  driver instead.
- **Interactive sign-in** (browser OAuth, 2FA prompts at every start): a
  driver can take a token as an input, but cannot click through a login page.
- **Clients needing a kernel module** that the gateway's kernel lacks.
- **`socks` clients cannot be fully fail-closed by the runner.** The bridge
  is, but a client like Tor talks to thousands of relays directly, and whether
  it ever sends traffic in the clear is up to the client. Drivers of this kind
  are labelled so.
- **dVPN clients with wallets**: technically `tun` or `socks`, but they hold
  money. Out of scope until there is a reason and a separate review.

Whether Astrill's Linux client can run headless is not known yet and has to be
checked before it is promised.

## Plan of work

1. **Runner** (`egress-run`) with the contract, setup/teardown/status, the
   three units and the sandbox; the address widening to `/24`.
2. **TrustTunnel as the first driver** (`socks`, the simplest): it runs on the
   runner side by side with nothing else changed. Its probe, failover and the
   health monitor must behave exactly as before. This is where the contract
   gets corrected if it is wrong.
3. **AmneziaWG and WARP** (`tun` + `port`, the hardest: adapter in the
   namespace, endpoint exception, cross-bridge peers).
4. **FPTN**; `fptn-egress.sh` and `egress-netns.sh` are deleted.
5. **`CATALOG` from drivers**, the egress page drawing forms from `inputs`.
6. **One new driver end to end — OpenVPN** — added as a driver directory and
   nothing else, as the proof that the goal is met.
7. **Signed driver delivery**, sharing the manifest with component-updates
   stage 1, which then starts.

Each step is its own release and must leave the house's internet exactly as
it was: the egress in use is migrated in a window where a reserve carries the
house (the fallback loop does this already if the migrated egress is stopped
first).

Each step ships first as a beta: work merges into the `beta` branch, which is
published as a GitHub prerelease `v2.34.0-beta.N` with the Debian version
`2.34.0~betaN` (`~` sorts below `2.34.0`, so the release replaces it; a
prerelease is never "latest", so self-update and the update check do not offer
it). `tools/channel.sh beta <deb>` keeps the installed release package and a
config snapshot on the gateway, probes every egress, installs the beta and
probes again, going back by itself if an egress that answered stops answering;
`tools/channel.sh release` goes back by hand. When a beta has proven itself,
`beta` merges into `main` and is released.

### Decisions made while building step 1

- The units are `shunt-driver@`, `-adapter@`, `-client@`, `-bridge@`, not
  `shunt-egress@`: that template still runs AmneziaWG and TrustTunnel through
  `egress-netns.sh` until they migrate.
- Slots are recorded in `/opt/shunt/config/egress-slots.json` under a lock,
  not in `settings.json`: the web process rewrites that file whole and the
  runner would race it.
- A fourth placeholder, `{driver}`, the driver's own directory (a shipped
  client config, the adapter).
- `internal: true` keeps a driver out of the egress list and the order: the
  shipped `selftest` driver, whose "client" is xray going straight out,
  exists only to exercise the runner on a real gateway.
- Inputs of type `file`, and any `secret` input, are files in
  `/opt/shunt/config/egress/<id>/<key>`; the others are in
  `settings.egresses.<id>.params`, falling back to the manifest's `default`.
- The adapter's `KEY=value` stdout is written by systemd to
  `/run/shunt-egress/<id>/facts` (`StandardOutput=truncate:`); its stdin is
  the plain inputs as JSON.
- Port drivers are validated and their `peers` opened in the host's
  fail-closed rules. Step 2 added their inbound on the host's bridge for a
  port with a `via` (TrustTunnel's WARP port, `warptt`); WARP's balancer
  with fallback on AmneziaWG is step 3.

### Corrections from step 2 (TrustTunnel)

- `inputs[].file`: the stored file's name when it is not the key
  (`endpoint.toml`, as the interface has always written it). On a plain
  input it names a file an older Shunt kept the value in (TrustTunnel's
  `upstream`), read after the settings and before the default.
- `adapter.when`: `before` the client (default) or `after` it is ready.
  Step 1 tied the order to `in_namespace`, but TrustTunnel's adapter needs
  the namespace's network (to resolve the endpoint over DoH: the namespace
  has no resolver, and plain port 53 is caught by the house's interception)
  and must still run before the client.
- `port.via`: where a port leads (`{"socks": "10.99.0.2:40001"}`); on a
  `socks` host the bridge dials it through the client.
- Migration of an egress is in `postinst` (`MIGRATED`): the old
  `shunt-egress@` unit is disabled and stopped, the driver unit takes over
  its enabled and running state; `shunt-driver@` has `Conflicts=` with the
  old instance so the two never build the same namespace at once.

### Corrections from step 3 (AmneziaWG and WARP)

- `client.env`: amneziawg-go forks into the background unless
  `WG_PROCESS_FOREGROUND=1`; systemd must see the process it started.
- `runtime_dirs`: amneziawg-go puts its control socket in
  `/run/amneziawg`, and `awg` (in the adapter, and in the health monitor's
  handshake check) looks for it there. The client and adapter units both get
  `RuntimeDirectory=`, so the directory is theirs, not root's; setup removes
  a real directory left by the old root-run unit, which would otherwise
  shadow it.
- AmneziaWG's adapter runs `after` the client: the interface must exist
  before `awg setconf`. It gets only `CAP_NET_ADMIN`, the keys come as a
  credential and the file handed to `awg` is deleted at once.
- Input type `json`: the I1 signature packet is an object
  (`{"enabled", "value"}`), passed through as the interface stores it.
- `port.fallback`: WARP on AmneziaWG falls back to TrustTunnel's WARP port.
  The bridge gives the `via` outbound an observatory and a balancer whose
  `fallbackTag` is the other driver's port, as egress-netns.sh's
  `relay-awg`/`relay-tt` pair did; fail-closed lets exactly that one
  host:port through.

### Corrections from step 4 (FPTN)

- `client.root`: `fptn-client-cli` refuses to run unless its uid is 0 ("You
  must be root to run this program"). A root client keeps the template's
  sandbox and gets only the capabilities it lists, so it has no
  `CAP_DAC_OVERRIDE` and can read only what root owns. The runner hides what
  root owns that is secret (`ROOT_HIDDEN`): `/run/private` (the other drivers'
  runtime directories), the shadow files, ssh keys, sudoers and the vendors'
  token files. Its own credentials stay readable, because systemd (259) shows
  a unit only its own directory under `/run/credentials`. Checked on the
  gateway: uid 0, `CapEff` `CAP_NET_ADMIN` only, `/etc/shadow` and
  `/run/private` denied.
- `log_dirs`: the client writes `/var/log/fptn` and fails to start ("Logger
  initialization failed") without it. The directory becomes `LogsDirectory=`.
- `dns.client` stays `none`. Every server in an FPTN token is an IPv4
  address, so the client needs no resolver, and the old DoH proxy on the
  veth (`fptn-ns-dns`, `doh_proxy_ns.py`) is gone. The client's attempts to
  rewrite `/etc/resolv.conf` fail on the read-only system and change
  nothing. The host's file was checked unchanged.
- `component` is used for the first time. If the program its `version`
  names is missing (the FPTN package is only a Suggests), setup stops before
  it builds a veth. The old unit's `ConditionPathExists` did the same: a
  start that fails after a veth exists makes the AdGuard client reconnect.
- The client takes the token only on its command line. A wrapper in the
  driver (`client`) reads it from the credentials and finds the veth and
  gateway from the namespace's default route. A driver may ship `client` as
  well as `adapter`, and both are installed executable.
- The token and the server name stay where the servers page writes them
  (`/etc/fptn-client/token`, `config/fptn-server`). postinst links them into
  `config/egress/fptn/` (`token`, `server`).
- Migration: dpkg removes `fptn-egress.sh` before postinst runs, so the old
  unit stops with no teardown. postinst clears what that script left behind
  and the driver's own setup does not: `fptn-ns-dns`, the port-53 RETURN
  rules and `veth-fptn`. It does so only when `veth-fptn` exists, because the
  driver's namespace is also called `fptn`.
- `egress-netns.sh`, `fptn-egress.sh` and `shunt-egress@.service` are frozen
  in `tests/legacy/`. The runner is still held to them there.
- Observed while testing: with the client's default bypass method
  (`sni-spoofing-yandex-26-4`), no FPTN server returned a ServerHello, under
  both the old script and the driver. With `obfuscation` the driver connected
  in 6 s and exited in France. `bypass` is an input, `obfuscation` by
  default.

### Corrections from step 6 (OpenVPN)

- Added as `drivers/openvpn` (manifest, adapter, README) and tests, with no
  change to the runner, the units or the web interface. The only other edits
  are tests that listed the shipped egresses: OpenVPN joins the end of the
  default order, switched off.
- The client is the distribution's `/usr/sbin/openvpn`, not `{bin}`. Shunt
  does not install the package, and until it is installed the driver does
  not start.
- The command line, which comes after `--config` and so wins over the file,
  fixes `--dev ovpn0 --dev-type tun --route-noexec --script-security 1`. It
  also passes `--disable-dco`, because the sandbox has
  `ProtectKernelModules=` and DCO would need the kernel's ovpn module. The
  device is `ovpn0`, not the sketch's `tun0`, so it is never confused with
  sing-box's `tun0` on the host.
- The adapter runs before the client, in the namespace, without
  capabilities. It pins every `remote` (in `<connection>` blocks too) to its
  IPv4 address over DoH and turns IPv6 transports into IPv4. It drops what
  the runner or the sandbox owns, refuses what cannot work (TAP, certificates
  in separate files, `config` includes, a required login that is missing),
  and keeps inline blocks byte for byte. OpenVPN sets the pushed address
  itself, so the adapter gives no `ADDRESS`, only `ENDPOINTS` and the
  optional `MTU`.
- The login, like the password, is a stored input, so both are under
  **Access** and neither is in `settings.json`. The sketch had the login as
  plain text. They reach the client as a file in its run directory, mode
  0600, owned by the driver's user.

### Corrections from step 5 (catalog and forms)

- AdGuard is the one built-in egress. Every other entry is read from the
  installed manifests (`egresses.fixed()`; `CATALOG` is kept as a name for
  the same mapping). Internal drivers (`selftest`, `warptt`) are skipped and
  so is a manifest the runner rejects. The read is cached on the
  modification times of the drivers directory and the slot file.
- The web process reads a slot without allocating or locking. The runner
  replaces the slot file whole, so a read sees one version or the other. A
  driver that has never run has no address (port 0, which nothing answers).
  Switching it on allocates the slot before the unit starts, so xray and the
  watchdog know where it will listen.
- `configured()` is the same test the runner makes: every required file or
  secret input is in `config/egress/<id>/`. A port is configured when its
  host is. For FPTN this means a token now, where before it was always
  "configured" and failed at start.
- Which inputs the page edits as parameters: plain inputs **without** a
  `file`. An input with a `file` is where an older Shunt kept it and keeps
  being written there (FPTN's server on its own page, TrustTunnel's
  protocol). For a driver other than the cascade, `/params` merges the keys
  it is sent and `null` restores the default. The cascade keeps its own
  validation and its replace-all semantics.
- Stored inputs go through `POST /api/egresses/<id>/input/<key>`: one line
  for a secret, text for a file, 64 KiB at most, the previous value kept as
  `.prev`, the unit restarted if the driver is on. A stored input that is a
  link (FPTN's token → `/etc/fptn-client/token`) keeps the link, and the file
  it names is replaced. AmneziaWG's and TrustTunnel's files get the same
  checks as on `/config`.
- The page keeps the forms made for AdGuard, AmneziaWG, TrustTunnel, FPTN and
  WARP (`DRV_TAILORED` lists the inputs each covers) and draws the rest from
  the manifest. Today that is only FPTN's bypass method. The diagnostics
  counter takes a driver's veth from the catalog (`iface`).

### Corrections from step 7a (signed delivery)

Step 7 ships in two betas: 7a (this) delivers drivers from the signed
manifest; 7b adds the component version check of component-updates stage 1
on top of the same manifest.

- **The manifest.** `components/manifest.json` with `manifest.json.sig` beside
  it, read from `raw.githubusercontent.com/<repo>/main/` by a release and from
  `.../beta/` by a beta, so a manifest is tried on betas before it reaches
  main. Besides `serial`,
  `issued` and `components` (empty until 7b), it has `drivers`:
  `{"<id>": {"version", "url", "sha256", "size", "requires"?, "label"?,
  "summary"?}}`. `url` is https; the archive goes on a release of this
  repository.
- **The key.** A dedicated ed25519 key, `~/.ssh/shunt_manifest_ed25519`,
  passphrase-protected and used through ssh-agent; it is not the key that
  reaches the gateway over ssh. Its public half is `packaging/allowed_signers`
  (principal and namespace `shunt-manifest`), installed as
  `/usr/share/shunt/allowed_signers`. `build.sh` refuses to build without it.
- **What the gateway checks** (`src/scripts/driver_store.py`): the signature
  over the exact bytes, before parsing; the structure; a serial not lower
  than the accepted one, and the same serial only with the same bytes. The
  accepted manifest and signature are kept in `/opt/shunt/config/` and
  re-verified whenever they are read. The highest serial and its digest are
  written first, to `manifest-serial.json`, so a write of the pair cut short
  cannot reopen the door to an older manifest. Every change (accepting,
  installing, removing) holds `driver-store.lock`.
- **What it installs.** Only an id the accepted manifest names, only if the
  download's sha256 is the manifest's and `requires` is met. The archive is
  `<id>/` with flat regular files: links, devices, subdirectories and odd
  names are refused, modes come from the build rule (`adapter` and `client`
  755, the rest 644), never from the archive. The unpacked driver must pass
  `egress_run.load` before it replaces anything; the swap is two renames, so
  a failure leaves the installed driver as it was.
- **Whose drivers it touches.** Only its own, recorded in
  `/opt/shunt/config/drivers-signed.json`. A driver dpkg owns (checked with
  `dpkg-query -S`) or one placed by hand is neither replaced nor removed.
  If a later Shunt ships the same id, dpkg takes it over and the store
  treats it as the package's.
- **Activation.** A new driver arrives off, at the end of the order, as in
  step 5. An update of a running driver restarts it (`try-restart`), and
  for a `port` driver its carrier, which builds the port's inbound at start; removal
  requires the egress to be off. Settings and stored inputs survive removal.
- **Interface.** "Additional drivers" on the VPN servers page:
  "Check" fetches, each row offers install, update or removal. The
  catalog is cached ten minutes. A driver's card says it came signed.
- **Maintainer side** (`tools/manifest.py`): `pack` (reproducible archive,
  checked by the runner), `set-driver` and `drop-driver` (bump the serial
  and drop the stale signature), `sign` (through ssh-agent), `verify` (as a
  gateway does). A test checks that the repository's manifest verifies
  against the shipped key.
- **Not in 7a.** Unsigned user drivers behind the "untrusted driver"
  switch, and `source: user` uploads, stay for later; the order rule
  "signed before unsigned" waits for them.

### Step 7b (component check)

Component-updates stage 1 on the same manifest: see "Corrections from stage
1" in `docs/plans/2026-12-07-component-updates.md`. Manifest no. 2 vets the
component versions now in the packages.

## Tests

- Manifest validation: every field, unknown fields refused, placeholders
  checked, a `tun` driver without `CAP_NET_ADMIN` refused.
- Runner against a fake `ip`/`iptables` (as `test_egress_config.py` and
  `test_mgmt_ap.py` do with fakes today): the rule set for each kind is
  exactly the one in use now — the 2.33.1 and 2.33.4 tests carry over and
  must pass unchanged for `amnezia` as a driver.
- Slot allocation: stable across restarts, never reuses a live slot, the
  existing four keep their addresses.
- Units generated for each driver: sandbox settings present, capabilities only
  as declared.
- Each ported egress: its old tests (`split_awg`, `tt_client`) pass as adapter
  tests.
- On the gateway, per step: before/after probes of every egress, the failover
  loop moving to a reserve and back.

## Risks

- **One runner, every egress.** A bug in it takes them all down at once, where
  today a bug in `run_amnezia` takes down one. Mitigation: migrate one egress
  per release, the reserve carrying the house during each, and the component
  store's rollback once it exists.
- **The sandbox can break a client** that expects to write somewhere or call
  something it is now denied. Found in step 2–4 for the existing four; for new
  drivers, the manifest has to say what it needs.
- **A contract that is too narrow** grows special cases until it is no
  contract. The table of the four existing egresses above is the guard: a fifth
  that needs a new field gets one, not an `if id == ...`.

## Open questions

1. AdGuard VPN: migrate into a namespace (an eighth step, after the rest), or keep as a built-in?
2. Should the `outbound` key-based servers be shown as drivers in the
   interface too (one list), or stay a separate section?
3. Where community drivers would come from, if ever: only via the signed
   manifest (maintainer-vetted), or also a user-supplied URL with the
   "untrusted" switch?
4. Astrill: does its Linux client run headless?

## Effort

| Step | Estimate |
|---|---|
| 1. Runner, units, sandbox, `/24` | 4–5 days |
| 2. TrustTunnel driver | 1–2 days |
| 3. AmneziaWG + WARP | 3 days |
| 4. FPTN, old scripts removed | 1 day |
| 5. `CATALOG` from drivers, forms from `inputs` | 2–3 days |
| 6. OpenVPN driver | 1 day |
| 7. Signed delivery (shared with updates stage 1) | 2 days |

About three weeks in all. After that, a new `tun` or `socks` client is a
driver directory: hours, and no Shunt release.
