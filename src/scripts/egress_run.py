#!/usr/bin/env python3
"""
egress-run: start any egress driver the same way.

    egress_run.py <id> {setup|supervise|teardown|status}
    egress_run.py --check [<driver dir>...]

A driver is a directory /opt/shunt/drivers/<id>/ with a manifest (driver.json)
and, optionally, an adapter. The contract is docs/plans/2026-12-08-egress-
drivers.md. This file is the runner that contract describes: the namespace,
veth, NAT and fail-closed plumbing that egress-netns.sh and fptn-egress.sh each
do today for their own clients, written once and driven by the manifest.

Three systemd units per driver (systemd/shunt-driver*.service):

  shunt-driver@<id>          root: setup (ExecStartPre), supervise (ExecStart),
                             teardown (ExecStopPost)
  shunt-driver-adapter@<id>  the adapter, sandboxed, no network unless the
                             manifest puts it in the namespace
  shunt-driver-client@<id>   the client, sandboxed, inside the namespace
  shunt-driver-bridge@<id>   xray as nobody, SOCKS on the veth address

The templates hold the sandbox; what differs per driver (the command, the
capabilities, the credentials) is a drop-in this runner writes at setup into
/run/systemd/system, so it never outlives a reboot or a driver's removal.

The unit names are shunt-driver*, not the plan's shunt-egress*: shunt-egress@
was egress-netns.sh's template while AmneziaWG and TrustTunnel ran on it.
"""
from __future__ import annotations

import fcntl
import ipaddress
import json
import os
import re
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

DRIVERS = Path(os.environ.get("SHUNT_DRIVERS", "/opt/shunt/drivers"))
CFG = Path(os.environ.get("SHUNT_CONFIG", "/opt/shunt/config"))
RUN = Path(os.environ.get("SHUNT_EGRESS_RUN", "/run/shunt-egress"))
UNITS = Path(os.environ.get("SHUNT_UNIT_RUNTIME", "/run/systemd/system"))
BIN = "/opt/shunt/egress/bin"
XRAY = "/opt/shunt/bin/xray"
CLIENT_RUN = "/run/shunt-driver"      # RuntimeDirectory= of adapter and client
RUNTIME = Path(os.environ.get("SHUNT_RUNTIME", "/run"))

CONTRACT = 1
KINDS = ("tun", "socks", "port")
# Every egress's /30 lives here; iptables.sh keeps it out of TPROXY as a whole.
NET = ipaddress.IPv4Network("192.168.244.0/24")
SLOTS = NET.num_addresses // 4
# The egresses that ran before drivers keep their addresses and ports, so
# xray's outbounds and the health monitor do not change under them.
FIXED = {"fptn": (0, 1082), "amnezia": (1, 1083), "trusttunnel": (2, 1084)}
PORT_BASE = 1090
BRIDGE_UID = 65534                    # nobody; the fail-closed rule matches it

CAPS = ("CAP_NET_ADMIN", "CAP_NET_RAW", "CAP_NET_BIND_SERVICE")
DEVICES = ("/dev/net/tun",)
PLACEHOLDERS = ("bin", "cred", "run", "driver")
# What a client that must run as uid 0 (client.root: FPTN's refuses anything
# else) still may not see. Without CAP_DAC_OVERRIDE root reads only what root
# owns -- which on this box is every secret: the other drivers' runtime
# directories (/run/private), the vendors' own token files, the system's.
# Its own credentials stay readable: systemd shows a unit only its own
# directory under /run/credentials.
ROOT_HIDDEN = ("/run/private", "/etc/shadow", "/etc/gshadow", "/etc/ssh", "/etc/sudoers",
               "/etc/sudoers.d", "/etc/fptn-client", "/opt/shunt/logs", "/var/lib",
               "/home", "/root")
# json: a structured value the driver's own form edits (AmneziaWG's I1,
# {"enabled", "value"}); the runner passes it through as stored.
INPUT_TYPES = ("text", "password", "int", "bool", "choice", "file", "json")
SOURCE_KINDS = ("github", "apt", "user")
ID_RE = re.compile(r"^[a-z][a-z0-9]{1,19}$")
KEY_RE = re.compile(r"^[a-z][a-z0-9_]{0,31}$")


class Invalid(ValueError):
    pass


# ── the manifest ────────────────────────────────────────────────────────────

def _obj(v, allowed, where, errs) -> bool:
    if not isinstance(v, dict):
        errs.append("%s: must be an object" % where)
        return False
    for k in v:
        if k not in allowed:
            errs.append("%s.%s: unknown field" % (where, k))
    return True


def _argv(v, where, errs) -> None:
    if not (isinstance(v, list) and v and all(isinstance(a, str) and a for a in v)):
        errs.append("%s: must be a non-empty list of strings" % where)
        return
    for a in v:
        for name in re.findall(r"\{([^{}]*)\}", a):
            if name not in PLACEHOLDERS:
                errs.append("%s: unknown placeholder {%s}" % (where, name))
    if not re.match(r"^(/|\{bin\}/|\{driver\}/)", v[0]):
        errs.append("%s: the program must be an absolute path, {bin}/... or {driver}/..." % where)


def _caps(v, where, errs) -> None:
    if not (isinstance(v, list) and all(c in CAPS for c in v)):
        errs.append("%s: only %s" % (where, ", ".join(CAPS)))


def _ipv4(s) -> bool:
    try:
        ipaddress.IPv4Network(s)
        return True
    except (ValueError, TypeError):
        return False


def _hostport(s) -> bool:
    if not isinstance(s, str) or ":" not in s:
        return False
    host, _, port = s.rpartition(":")
    try:
        ipaddress.IPv4Address(host)
    except ValueError:
        return False
    return port.isdigit() and 0 < int(port) < 65536


def validate(m) -> list[str]:
    """Every problem with a manifest, in words; empty if it is sound."""
    errs: list[str] = []
    top = ("id", "label", "kind", "contract", "client", "routing", "endpoints",
           "inputs", "health", "component", "adapter", "dns", "port", "internal", "runtime_dirs", "log_dirs")
    if not _obj(m, top, "driver", errs):
        return errs
    for k in ("id", "label", "kind", "contract"):
        if k not in m:
            errs.append("driver.%s: required" % k)
    if errs:
        return errs
    if not (isinstance(m["id"], str) and ID_RE.match(m["id"])):
        errs.append("driver.id: 2-20 characters, a-z and 0-9, starting with a letter")
    if not (isinstance(m["label"], str) and m["label"].strip()):
        errs.append("driver.label: required")
    if m["contract"] != CONTRACT:
        errs.append("driver.contract: this runner speaks contract %d" % CONTRACT)
    kind = m["kind"]
    if kind not in KINDS:
        errs.append("driver.kind: one of %s" % ", ".join(KINDS))
        return errs
    if "internal" in m and not isinstance(m["internal"], bool):
        errs.append("driver.internal: true or false")

    if kind == "port":
        for k in ("client", "routing", "endpoints", "adapter", "dns"):
            if k in m:
                errs.append("driver.%s: a port driver has no client of its own" % k)
        p = m.get("port")
        if p is None:
            errs.append("driver.port: required for a port driver")
        elif _obj(p, ("host", "port", "peers", "sniff", "via", "fallback"), "port", errs):
            if not (isinstance(p.get("host"), str) and ID_RE.match(p["host"])):
                errs.append("port.host: the id of the driver whose bridge carries it")
            if not (isinstance(p.get("port"), int) and 0 < p["port"] < 65536):
                errs.append("port.port: 1-65535")
            if "sniff" in p and not isinstance(p["sniff"], bool):
                errs.append("port.sniff: true or false")
            v = p.get("via")
            if v is not None and _obj(v, ("socks",), "port.via", errs):
                if not _hostport(v.get("socks")):
                    errs.append("port.via.socks: address:port")
            fb = p.get("fallback")
            if fb is not None:
                if v is None:
                    errs.append("port.fallback: only a port with a via falls back")
                if _obj(fb, ("driver", "port"), "port.fallback", errs):
                    if not (isinstance(fb.get("driver"), str) and ID_RE.match(fb["driver"])):
                        errs.append("port.fallback.driver: a driver id")
                    if not (isinstance(fb.get("port"), int) and 0 < fb["port"] < 65536):
                        errs.append("port.fallback.port: 1-65535")
            for i, peer in enumerate(p.get("peers", [])):
                w = "port.peers[%d]" % i
                if _obj(peer, ("driver", "port"), w, errs):
                    if not (isinstance(peer.get("driver"), str) and ID_RE.match(peer["driver"])):
                        errs.append("%s.driver: a driver id" % w)
                    if not (isinstance(peer.get("port"), int) and 0 < peer["port"] < 65536):
                        errs.append("%s.port: 1-65535" % w)
    else:
        if "port" in m:
            errs.append("driver.port: only a port driver has one")
        c = m.get("client")
        if c is None:
            errs.append("driver.client: required")
        elif _obj(c, ("exec", "env", "ready", "capabilities", "devices", "root"), "client", errs):
            _argv(c.get("exec"), "client.exec", errs)
            if "root" in c and not isinstance(c["root"], bool):
                errs.append("client.root: true or false")
            env = c.get("env", {})
            if not (isinstance(env, dict) and all(
                    isinstance(k, str) and re.match(r"^[A-Z_][A-Z0-9_]*$", k) and isinstance(v, str)
                    and "\n" not in v for k, v in env.items())):
                errs.append("client.env: NAME: \"value\" pairs")
            r = c.get("ready")
            if r is None:
                errs.append("client.ready: required")
            elif _obj(r, ("interface", "listen", "timeout"), "client.ready", errs):
                if ("interface" in r) == ("listen" in r):
                    errs.append("client.ready: exactly one of interface or listen")
                if kind == "tun" and "interface" not in r:
                    errs.append("client.ready: a tun client is ready when its interface is")
                if kind == "socks" and "listen" not in r:
                    errs.append("client.ready: a socks client is ready when it listens")
                if "interface" in r and not (isinstance(r["interface"], str)
                                             and re.match(r"^[a-z][a-z0-9]{0,14}$", r["interface"])):
                    errs.append("client.ready.interface: an interface name")
                if "listen" in r and not _hostport(r["listen"]):
                    errs.append("client.ready.listen: address:port")
                t = r.get("timeout", 30)
                if not (isinstance(t, int) and 1 <= t <= 300):
                    errs.append("client.ready.timeout: 1-300 seconds")
            caps = c.get("capabilities", [])
            _caps(caps, "client.capabilities", errs)
            devs = c.get("devices", [])
            if not (isinstance(devs, list) and all(d in DEVICES for d in devs)):
                errs.append("client.devices: only %s" % ", ".join(DEVICES))
            if kind == "tun" and isinstance(caps, list) and isinstance(devs, list):
                if "CAP_NET_ADMIN" not in caps or "/dev/net/tun" not in devs:
                    errs.append("client: a tun client needs CAP_NET_ADMIN and /dev/net/tun")
        if kind == "tun":
            if m.get("routing") not in ("runner", "client"):
                errs.append("driver.routing: runner or client")
        elif "routing" in m:
            errs.append("driver.routing: only a tun driver has routes")
        ep = m.get("endpoints")
        if ep is None:
            errs.append("driver.endpoints: required")
        elif not (ep in ("adapter", "any") or
                  (isinstance(ep, list) and ep and all(_ipv4(e) for e in ep))):
            errs.append("driver.endpoints: \"adapter\", \"any\" or a list of IPv4 addresses")
        a = m.get("adapter")
        if a is not None and _obj(a, ("exec", "in_namespace", "when", "capabilities"),
                                  "adapter", errs):
            if "exec" in a:
                _argv(a["exec"], "adapter.exec", errs)
            if "in_namespace" in a and not isinstance(a["in_namespace"], bool):
                errs.append("adapter.in_namespace: true or false")
            if a.get("when", "before") not in ("before", "after"):
                errs.append("adapter.when: before (the client) or after (it is ready)")
            if "capabilities" in a:
                _caps(a["capabilities"], "adapter.capabilities", errs)
                if a["capabilities"] and not a.get("in_namespace"):
                    errs.append("adapter.capabilities: only an adapter in the namespace has any")
        if ep == "adapter" and a is None:
            errs.append("driver.endpoints: \"adapter\" needs an adapter")
        d = m.get("dns")
        if d is not None and _obj(d, ("client", "bridge"), "dns", errs):
            if d.get("client", "none") not in ("host-doh", "none"):
                errs.append("dns.client: host-doh or none")
            if "bridge" in d and not _ipv4(d["bridge"]):
                errs.append("dns.bridge: an IPv4 address")

    for key, under in (("runtime_dirs", "/run"), ("log_dirs", "/var/log")):
        rd = m.get(key, [])
        if not (isinstance(rd, list) and all(isinstance(x, str) and re.match(r"^[a-z][a-z0-9_-]{0,31}$", x)
                                             for x in rd)):
            errs.append("driver.%s: plain directory names under %s" % (key, under))
        elif rd and kind == "port":
            errs.append("driver.%s: a port driver runs nothing" % key)

    seen = set()
    inputs = m.get("inputs", [])
    if not isinstance(inputs, list):
        errs.append("driver.inputs: a list")
        inputs = []
    for i, inp in enumerate(inputs):
        w = "inputs[%d]" % i
        if not _obj(inp, ("key", "type", "label", "secret", "required", "default",
                          "min", "max", "choices", "file"), w, errs):
            continue
        key = inp.get("key")
        if not (isinstance(key, str) and KEY_RE.match(key)) or key == "inputs":
            errs.append("%s.key: a-z, 0-9 and _, not \"inputs\"" % w)
        elif key in seen:
            errs.append("%s.key: %s twice" % (w, key))
        seen.add(key)
        t = inp.get("type")
        if t not in INPUT_TYPES:
            errs.append("%s.type: one of %s" % (w, ", ".join(INPUT_TYPES)))
        if not (isinstance(inp.get("label"), str) and inp["label"].strip()):
            errs.append("%s.label: required" % w)
        for b in ("secret", "required"):
            if b in inp and not isinstance(inp[b], bool):
                errs.append("%s.%s: true or false" % (w, b))
        if ("min" in inp or "max" in inp) and t != "int":
            errs.append("%s: min and max are for int" % w)
        if t == "choice" and not (isinstance(inp.get("choices"), list) and inp["choices"]):
            errs.append("%s.choices: required for a choice" % w)
        if "choices" in inp and t != "choice":
            errs.append("%s.choices: only for a choice" % w)
        if "file" in inp:
            if not (isinstance(inp["file"], str) and re.match(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}$", inp["file"])):
                errs.append("%s.file: a plain file name" % w)

    h = m.get("health")
    if h is not None and _obj(h, ("extra", "keepalive"), "health", errs):
        if h.get("extra") is not None:
            _argv(h["extra"], "health.extra", errs)
        if "keepalive" in h:
            # Seconds between requests the watchdog sends through the egress
            # while it is on, for a client that sends nothing while idle. A
            # port rides its host's connection and has none of its own.
            k = h["keepalive"]
            if kind == "port":
                errs.append("health.keepalive: a port rides its host's connection")
            elif not (type(k) is int and 60 <= k <= 3600):
                errs.append("health.keepalive: 60-3600 seconds")

    comp = m.get("component")
    if comp is not None and _obj(comp, ("name", "version", "version_re", "source"), "component", errs):
        if "version" in comp:
            _argv(comp["version"], "component.version", errs)
        if "version_re" in comp:
            try:
                re.compile(comp["version_re"])
            except (re.error, TypeError):
                errs.append("component.version_re: not a regular expression")
        s = comp.get("source")
        if s is not None and _obj(s, ("kind", "repo", "asset", "package"), "component.source", errs):
            if s.get("kind") not in SOURCE_KINDS:
                errs.append("component.source.kind: one of %s" % ", ".join(SOURCE_KINDS))
    return errs


def load(ident: str, root: Path | None = None) -> dict:
    root = root or DRIVERS
    if not ID_RE.match(ident or ""):
        raise Invalid("not a driver id: %r" % ident)
    path = root / ident / "driver.json"
    try:
        m = json.loads(path.read_text())
    except FileNotFoundError:
        raise Invalid("no driver %s (%s)" % (ident, path))
    except ValueError as e:
        raise Invalid("%s: %s" % (path, e))
    errs = validate(m)
    if not errs and m["id"] != ident:
        errs.append("driver.id: %s, but its directory is %s" % (m["id"], ident))
    if errs:
        raise Invalid("%s:\n  %s" % (path, "\n  ".join(errs)))
    return m


def installed(root: Path | None = None) -> list[dict]:
    root = root or DRIVERS
    out = []
    for d in sorted(root.glob("*/driver.json")):
        try:
            out.append(load(d.parent.name, root))
        except Invalid as e:
            print(e, file=sys.stderr)
    return out


# ── addresses ───────────────────────────────────────────────────────────────

@dataclass
class Slot:
    index: int
    port: int

    @property
    def subnet(self) -> str:
        return "%s/30" % NET[4 * self.index]

    @property
    def host(self) -> str:
        return str(NET[4 * self.index + 1])

    @property
    def ns(self) -> str:
        return str(NET[4 * self.index + 2])


def _slots_file() -> Path:
    return CFG / "egress-slots.json"


def slot(ident: str, allocate: bool = True) -> Slot | None:
    """
    The driver's /30, kept across restarts in egress-slots.json (not
    settings.json: the web process rewrites that file whole, and a runner
    writing it too would race it). A slot once given is never handed to
    another driver while the record holds it.
    """
    if ident in FIXED:
        i, port = FIXED[ident]
        return Slot(i, port)
    path = _slots_file()
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(str(path) + ".lock", "a") as lk:
        fcntl.flock(lk, fcntl.LOCK_EX)
        try:
            data = json.loads(path.read_text())
        except (FileNotFoundError, ValueError):
            data = {}
        if ident in data:
            return Slot(data[ident], PORT_BASE + data[ident])
        if not allocate:
            return None
        used = set(data.values()) | {i for i, _ in FIXED.values()}
        free = [i for i in range(SLOTS) if i not in used]
        if not free:
            raise Invalid("no free address slot in %s" % NET)
        data[ident] = free[0]
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, indent=1, sort_keys=True) + "\n")
        os.replace(tmp, path)
        return Slot(free[0], PORT_BASE + free[0])


# ── the system ──────────────────────────────────────────────────────────────

class System:
    """Every command the runner issues goes through here; tests replace it."""

    def run(self, *argv: str, check: bool = True) -> subprocess.CompletedProcess:
        p = subprocess.run(list(argv), capture_output=True, text=True)
        if check and p.returncode != 0:
            raise RuntimeError("%s: %s" % (" ".join(argv), (p.stderr or p.stdout).strip()))
        return p

    def ok(self, *argv: str) -> bool:
        return self.run(*argv, check=False).returncode == 0

    def out(self, *argv: str) -> str:
        return self.run(*argv, check=False).stdout

    def sleep(self, s: float) -> None:
        time.sleep(s)

    def has(self, prog: str) -> bool:
        from shutil import which
        return which(prog) is not None

    def exists(self, path: str) -> bool:
        return os.path.exists(path)


@dataclass
class Egress:
    m: dict
    slot: Slot
    sys: System = field(default_factory=System)

    @property
    def id(self) -> str:
        return self.m["id"]

    @property
    def ns(self) -> str:
        return self.id

    @property
    def veth(self) -> str:
        return "vd%d" % self.slot.index

    @property
    def veth_ns(self) -> str:
        return "vd%dn" % self.slot.index

    @property
    def run_dir(self) -> Path:
        return RUN / self.id

    @property
    def unit(self) -> str:
        return "shunt-driver@%s.service" % self.id

    def sub(self, part: str) -> str:
        return "shunt-driver-%s@%s.service" % (part, self.id)

    def nsx(self, *argv: str) -> tuple:
        return ("ip", "netns", "exec", self.ns) + argv


def wan(sys_: System) -> str:
    for line in sys_.out("ip", "route", "show", "default").splitlines():
        parts = line.split()
        if parts[:1] == ["default"] and "dev" in parts:
            return parts[parts.index("dev") + 1]
    return ""


def wait_wan(sys_: System, tries: int = 75) -> str:
    # 2026-10-22: after a power cut an egress started before the provider's
    # DHCP answered; its first packets fell through to sing-box's table, left
    # un-NATed, and conntrack pinned that flow for 9 hours (egress-netns.sh).
    for _ in range(tries):
        w = wan(sys_)
        if w:
            return w
        sys_.sleep(1)
    raise RuntimeError("no default route after %d s -- not starting without a way out" % tries)


def wait_clock(sys_: System, tries: int = 60) -> None:
    # The same night the clock came back 35 days behind: certificates "not yet
    # valid", handshakes taken for replays. Past 60 s start anyway.
    for _ in range(tries):
        if sys_.out("timedatectl", "show", "-p", "NTPSynchronized", "--value").strip() == "yes":
            return
        sys_.sleep(1)
    print("clock not synchronised after %d s -- starting anyway" % tries, file=sys.stderr)


def peers_of(e: Egress, drivers: list[dict]) -> list[tuple[str, int]]:
    """(address, port) a port driver hosted on this bridge may open across."""
    out = []
    for d in drivers:
        p = d.get("port") if d.get("kind") == "port" else None
        if not p or p.get("host") != e.id:
            continue
        for peer in p.get("peers", []) + ([p["fallback"]] if p.get("fallback") else []):
            s = slot(peer["driver"], allocate=False)
            if s and (s.ns, peer["port"]) not in out:
                out.append((s.ns, peer["port"]))
    return out


def plumbing(e: Egress, wan_if: str, peers: list[tuple[str, int]]) -> list[tuple]:
    """
    The namespace, veth, NAT and fail-closed rules for one slot: the very
    commands egress-netns.sh's setup issues today, in its order. The tests
    hold the two side by side.
    """
    s, ns, v, vn = e.slot, e.ns, e.veth, e.veth_ns
    cmds = [
        ("ip", "netns", "add", ns),
        ("ip", "link", "add", v, "type", "veth", "peer", "name", vn),
        ("ip", "link", "set", vn, "netns", ns),
        ("ip", "addr", "add", s.host + "/30", "dev", v),
        ("ip", "link", "set", v, "up"),
        ("ip", "-n", ns, "addr", "add", s.ns + "/30", "dev", vn),
        ("ip", "-n", ns, "link", "set", vn, "up"),
        ("ip", "-n", ns, "link", "set", "lo", "up"),
        ("ip", "-n", ns, "route", "add", "default", "via", s.host),
        # The other egresses' bridges stay reachable once a tunnel takes the
        # default route (AmneziaWG's WARP port falls back through TrustTunnel's).
        ("ip", "-n", ns, "route", "add", str(NET), "via", s.host),
        # No global IPv6 here; an enabled stack only produces instant
        # EHOSTUNREACH on AAAA addresses (the trap that held AdGuard 6.5 h).
        e.nsx("sysctl", "-qw", "net.ipv6.conf.all.disable_ipv6=1"),
        e.nsx("sysctl", "-qw", "net.ipv6.conf.default.disable_ipv6=1"),
        ("iptables", "-t", "nat", "-A", "POSTROUTING", "-s", s.subnet, "-o", wan_if, "-j", "MASQUERADE"),
        ("iptables", "-I", "FORWARD", "1", "-d", s.subnet, "-m", "conntrack",
         "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"),
        ("iptables", "-I", "FORWARD", "2", "-s", s.subnet, "-j", "ACCEPT"),
        # sing-box's auto_route grabs forwarded traffic too: main only, and
        # if main has no way out, refuse rather than fall through to sing-box.
        ("ip", "rule", "add", "from", s.subnet, "priority", "40", "lookup", "main"),
        ("ip", "rule", "add", "from", s.subnet, "priority", "41", "unreachable"),
        # A flow left from before may have been recorded without NAT; it would
        # keep its private source for good. Best effort (setup).
        ("conntrack", "-D", "-s", s.ns),
    ]
    # Fail closed (2.33.1): whatever runs as the bridge's uid may answer over
    # the veth but never start anything through it -- not to the internet and
    # not to the host's own veth addresses -- except the peers declared.
    cmds.append(e.nsx("iptables", "-A", "OUTPUT", "-o", vn, "-m", "conntrack",
                      "--ctstate", "ESTABLISHED", "--ctdir", "REPLY", "-j", "ACCEPT"))
    for addr, port in peers:
        cmds.append(e.nsx("iptables", "-A", "OUTPUT", "-o", vn, "-d", addr, "-p", "tcp",
                          "--dport", str(port), "-m", "owner", "--uid-owner", str(BRIDGE_UID),
                          "-j", "ACCEPT"))
    cmds.append(e.nsx("iptables", "-A", "OUTPUT", "-o", vn, "-m", "owner", "--uid-owner",
                      str(BRIDGE_UID), "-j", "REJECT", "--reject-with", "icmp-host-unreachable"))
    return cmds


def unplumbing(e: Egress, wan_if: str) -> list[tuple]:
    s = e.slot
    return [
        ("ip", "netns", "del", e.ns),
        ("ip", "link", "del", e.veth),
        ("ip", "rule", "del", "from", s.subnet, "priority", "40", "lookup", "main"),
        ("ip", "rule", "del", "from", s.subnet, "priority", "41", "unreachable"),
        ("iptables", "-t", "nat", "-D", "POSTROUTING", "-s", s.subnet, "-o", wan_if, "-j", "MASQUERADE"),
        ("iptables", "-D", "FORWARD", "-d", s.subnet, "-m", "conntrack",
         "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"),
        ("iptables", "-D", "FORWARD", "-s", s.subnet, "-j", "ACCEPT"),
    ]


# ── units ───────────────────────────────────────────────────────────────────

def _q(arg: str) -> str:
    """One argv word for an Exec= line: quoted, with $ and % taken literally."""
    arg = arg.replace("\\", "\\\\").replace('"', '\\"').replace("$", "$$").replace("%", "%%")
    return '"%s"' % arg


def expand(e: Egress, argv: list[str]) -> str:
    """
    An Exec= line. {cred} becomes %d, systemd's own name for the unit's
    $CREDENTIALS_DIRECTORY, so the path is the one systemd made for this start.
    """
    marks = {"bin": BIN, "run": "%s/%s" % (CLIENT_RUN, e.id),
             "driver": str(DRIVERS / e.id), "cred": "\0CRED\0"}
    words = []
    for a in argv:
        a = re.sub(r"\{(bin|run|driver|cred)\}", lambda mm: marks[mm.group(1)], a)
        words.append(_q(a).replace("\0CRED\0", "%d"))
    return " ".join(words)


def _plain_from_file(path: Path, inp: dict):
    try:
        v = path.read_text().strip()
    except OSError:
        return None
    t = inp["type"]
    if t == "choice":
        return v if v in inp["choices"] else None
    if t == "int":
        return int(v) if re.fullmatch(r"-?\d+", v) else None
    if t == "bool":
        return {"true": True, "false": False, "1": True, "0": False}.get(v.lower())
    return v or None


def inputs_of(e: Egress) -> tuple[dict, list[tuple[str, Path]]]:
    """
    (plain inputs with defaults, [(credential name, file)]). Files and secret
    values live root-only in /opt/shunt/config/egress/<id>/<file or key>, as
    awg.conf does today; the rest in settings.json under egresses.<id>.params.
    """
    try:
        params = json.loads((CFG / "settings.json").read_text()).get(
            "egresses", {}).get(e.id, {}).get("params", {})
    except (FileNotFoundError, ValueError, AttributeError):
        params = {}
    plain, files = {}, []
    for inp in e.m.get("inputs", []):
        k = inp["key"]
        if inp["type"] == "file" or inp.get("secret"):
            f = CFG / "egress" / e.id / inp.get("file", k)
            if f.is_file():
                files.append((k, f))
            elif inp.get("required"):
                raise RuntimeError("%s: required input %s is missing (%s)" % (e.id, k, f))
        elif k in params:
            plain[k] = params[k]
        elif "file" in inp and _plain_from_file(CFG / "egress" / e.id / inp["file"], inp) is not None:
            # A value an older Shunt kept in a file of its own (TrustTunnel's
            # "upstream"), used until the settings say otherwise.
            plain[k] = _plain_from_file(CFG / "egress" / e.id / inp["file"], inp)
        elif "default" in inp:
            plain[k] = inp["default"]
        elif inp.get("required"):
            raise RuntimeError("%s: required input %s is not set" % (e.id, k))
    return plain, files


def dropins(e: Egress, files: list[tuple[str, Path]]) -> dict[str, str]:
    """{unit name: drop-in text} for the units whose content is per driver."""
    m, rd = e.m, e.run_dir
    # Extra runtime directories the client and its adapter share (AmneziaWG's
    # UAPI socket in /run/amneziawg), each the unit user's own.
    runtime = ["RuntimeDirectory=%s" % x for x in m.get("runtime_dirs", [])]
    # A client that insists on a log file of its own (FPTN: /var/log/fptn)
    # gets that directory and no other place to write.
    runtime += ["LogsDirectory=%s" % x for x in m.get("log_dirs", [])]
    creds = ["LoadCredential=inputs:%s/inputs.json" % rd]
    creds += ["LoadCredential=%s:%s" % (k, f) for k, f in files]
    out = {}
    c = m.get("client")
    if c:
        caps = " ".join(c.get("capabilities", []))
        lines = ["[Service]", "ExecStart=", "ExecStart=" + expand(e, c["exec"])]
        if c.get("root"):
            # uid 0 with only the capabilities listed: no DAC override, no
            # SYS_ADMIN, read-only system, and root's own secrets hidden.
            lines += ["DynamicUser=no", "User=root"]
            lines += ["InaccessiblePaths=-%s" % x for x in ROOT_HIDDEN]
        else:
            lines.append("User=shunt-%s" % e.id)
        lines += ["CapabilityBoundingSet=" + caps, "AmbientCapabilities=" + caps]
        lines += ["DeviceAllow=%s rw" % d for d in c.get("devices", [])]
        lines += ["Environment=%s" % _q("%s=%s" % kv) for kv in sorted(c.get("env", {}).items())]
        lines += runtime
        out[e.sub("client")] = "\n".join(lines + creds) + "\n"
    a = m.get("adapter")
    if a is not None:
        caps = " ".join(a.get("capabilities", []))
        lines = ["[Service]", "ExecStart=",
                 "ExecStart=" + expand(e, a.get("exec", ["{driver}/adapter"])),
                 "User=shunt-%s" % e.id,
                 "CapabilityBoundingSet=" + caps, "AmbientCapabilities=" + caps,
                 "StandardInput=file:%s/inputs.json" % rd,
                 "StandardOutput=truncate:%s/facts" % rd] + runtime
        if a.get("in_namespace"):
            lines.append("NetworkNamespacePath=/run/netns/%s" % e.ns)
        else:
            lines.append("PrivateNetwork=yes")
        out[e.sub("adapter")] = "\n".join(lines + creds) + "\n"
    return out


def write_dropins(e: Egress, files) -> None:
    for unit, text in dropins(e, files).items():
        d = UNITS / (unit + ".d")
        d.mkdir(parents=True, exist_ok=True)
        (d / "50-driver.conf").write_text(text)


def bridge_config(e: Egress, facts: dict, drivers: list[dict] = ()) -> dict:
    """
    xray on the veth address: the one way in, the same for every kind, plus
    an inbound for each port driver this bridge hosts (TrustTunnel's WARP
    port: the relay in Miami, reached through this tunnel).
    """
    m, s = e.m, e.slot
    inbound = {"tag": "socks-in", "listen": s.ns, "port": s.port, "protocol": "socks",
               "settings": {"auth": "noauth", "udp": True}}
    cfg = {"log": {"loglevel": "warning", "access": "none"}, "inbounds": [inbound]}
    if m["kind"] == "socks":
        host, _, port = m["client"]["ready"]["listen"].rpartition(":")
        cfg["outbounds"] = [{"protocol": "socks", "tag": "out",
                             "settings": {"servers": [{"address": host, "port": int(port)}]}}]
    else:
        dns = (m.get("dns") or {}).get("bridge") or facts.get("DNS") or "1.1.1.1"
        cfg["dns"] = {"servers": [dns]}
        cfg["outbounds"] = [{"protocol": "freedom", "tag": "out",
                             "streamSettings": {"sockopt": {"domainStrategy": "UseIP"}}}]
    rules, balancers, watched = [], [], []
    for d in drivers:
        p = d.get("port") if d.get("kind") == "port" else None
        if not p or p.get("host") != e.id or not p.get("via"):
            continue
        tag = d["id"]
        inb = {"tag": tag + "-in", "listen": s.ns, "port": p["port"], "protocol": "socks",
               "settings": {"auth": "noauth", "udp": False}}
        if p.get("sniff"):
            # The site's name, not the address dialled, goes on: WARP resolves
            # it itself and leaves over IPv6 (egress-netns.sh, 2026-10-20).
            inb["sniffing"] = {"enabled": True, "destOverride": ["http", "tls"], "routeOnly": False}
        host, _, port = p["via"]["socks"].rpartition(":")
        out = {"protocol": "socks", "tag": tag + "-via",
               "settings": {"servers": [{"address": host, "port": int(port)}]}}
        if m["kind"] == "socks":
            # The relay is reachable only through the tunnel, i.e. the client.
            out["streamSettings"] = {"sockopt": {"dialerProxy": "out"}}
        cfg["inbounds"].append(inb)
        cfg["outbounds"].append(out)
        fb = p.get("fallback")
        fs = slot(fb["driver"], allocate=False) if fb else None
        if fs:
            # The same relay on another driver's bridge: taken while the road
            # through this tunnel does not answer (2026-10-22: AmneziaWG down
            # 9 hours, WARP with it). The fail-closed rules let exactly that
            # address and port through (peers_of).
            cfg["outbounds"].append({"protocol": "socks", "tag": tag + "-fallback",
                                     "settings": {"servers": [{"address": fs.ns, "port": fb["port"]}]}})
            watched.append(tag + "-via")
            balancers.append({"tag": tag, "selector": [tag + "-via"], "fallbackTag": tag + "-fallback"})
            rules.append({"type": "field", "inboundTag": [tag + "-in"], "balancerTag": tag})
        else:
            rules.append({"type": "field", "inboundTag": [tag + "-in"], "outboundTag": tag + "-via"})
    if watched:
        cfg["observatory"] = {"subjectSelector": watched,
                              "probeURL": "https://www.google.com/generate_204", "probeInterval": "15s"}
    if rules:
        cfg["routing"] = {"rules": rules}
        if balancers:
            cfg["routing"] = {"balancers": balancers, "rules": rules}
    return cfg


def parse_facts(text: str) -> dict:
    facts = {}
    for line in text.splitlines():
        k, sep, v = line.strip().partition("=")
        if sep and re.match(r"^[A-Z][A-Z0-9_]*$", k):
            facts[k] = v.strip().strip("'\"")
    return facts


def endpoints_of(e: Egress, facts: dict) -> list[str]:
    ep = e.m.get("endpoints")
    if ep == "adapter":
        ep = [x for x in re.split(r"[,\s]+", facts.get("ENDPOINTS", "")) if x]
    if not isinstance(ep, list):
        return []
    return [x for x in ep if _ipv4(x)]


def routes(e: Egress, facts: dict) -> list[tuple]:
    """routing: runner -- the namespace's default through the tunnel (run_amnezia)."""
    iface = e.m["client"]["ready"]["interface"]
    cmds = []
    if facts.get("ADDRESS"):
        cmds.append(("ip", "-n", e.ns, "addr", "add", facts["ADDRESS"], "dev", iface))
    up = ("ip", "-n", e.ns, "link", "set", iface)
    if facts.get("MTU"):
        up += ("mtu", facts["MTU"])
    cmds.append(up + ("up",))
    for ep in endpoints_of(e, facts):
        cmds.append(("ip", "-n", e.ns, "route", "add", ep if "/" in ep else ep + "/32",
                     "via", e.slot.host))
        # The route takes the house's own connections to that server out of
        # the veth too, where fail-closed would stop them (2.33.4): let the
        # bridge reach the server itself, and nothing else on that side.
        cmds.append(e.nsx("iptables", "-I", "OUTPUT", "1", "-o", e.veth_ns, "-d", ep,
                          "-m", "owner", "--uid-owner", str(BRIDGE_UID), "-j", "ACCEPT"))
    cmds.append(("ip", "-n", e.ns, "route", "replace", "default", "dev", iface))
    return cmds


# ── actions ─────────────────────────────────────────────────────────────────

def ready(e: Egress) -> bool:
    r = e.m["client"]["ready"]
    if "interface" in r:
        return e.sys.ok("ip", "-n", e.ns, "link", "show", r["interface"])
    return listening(e, r["listen"])


def listening(e: Egress, addr: str) -> bool:
    for line in e.sys.out(*e.nsx("ss", "-tlnH")).splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[3] == addr:
            return True
    return False


def wait_for(e: Egress, test, timeout: float, step: float = 0.2) -> bool:
    for _ in range(int(timeout / step)):
        if test():
            return True
        e.sys.sleep(step)
    return test()


def component_missing(e: Egress) -> str | None:
    """
    The program the driver's component names, when it is not installed. A
    client from a package the box may lack (FPTN's is a Suggests) fails
    here, before any veth is built: a start that fails after building one
    makes the AdGuard client reconnect, and the old unit's
    ConditionPathExists kept that from happening once a minute.
    """
    v = (e.m.get("component") or {}).get("version")
    if not v:
        return None
    prog = re.sub(r"\{(bin|driver)\}", lambda mm: {"bin": BIN, "driver": str(DRIVERS / e.id)}[mm.group(1)], v[0])
    return None if e.sys.exists(prog) else prog


def setup(e: Egress, drivers: list[dict]) -> None:
    teardown(e)
    gone = component_missing(e)
    if gone:
        raise RuntimeError("%s: %s is not installed" % (e.id, gone))
    w = wait_wan(e.sys)
    wait_clock(e.sys)
    plain, files = inputs_of(e)
    e.run_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(e.run_dir, 0o711)
    p = e.run_dir / "inputs.json"
    fd = os.open(str(p), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(plain, f)
    for cmd in plumbing(e, w, peers_of(e, drivers)):
        if cmd[0] == "conntrack":
            if e.sys.has("conntrack"):
                e.sys.run(*cmd, check=False)
            continue
        e.sys.run(*cmd)
    # A runtime directory the egress's root-run predecessor made (AmneziaWG's
    # /run/amneziawg under egress-netns.sh) is a real directory where systemd
    # wants its link to /run/private for a dynamic user.
    for x in e.m.get("runtime_dirs", []):
        d = RUNTIME / x
        if d.is_dir() and not d.is_symlink():
            e.sys.run("rm", "-rf", str(d), check=False)
    write_dropins(e, files)
    e.sys.run("systemctl", "daemon-reload")


def supervise(e: Egress, drivers: list[dict] = (), poll: float = 3.0, forever: bool = True) -> int:
    """
    Bring the parts up in order, then watch them. Returning is the egress
    dying: the unit fails, its BindsTo= parts stop with it, and systemd
    starts the whole again with its backoff.
    """
    m = e.m
    a = m.get("adapter")
    if a is not None and a.get("when", "before") == "before":
        if not e.sys.ok("systemctl", "start", e.sub("adapter")):
            print("adapter failed", file=sys.stderr)
            return 1
    e.sys.run("systemctl", "start", "--no-block", e.sub("client"))
    timeout = m["client"]["ready"].get("timeout", 30)
    if not wait_for(e, lambda: ready(e), timeout):
        print("client not ready after %d s" % timeout, file=sys.stderr)
        return 1
    if a is not None and a.get("when") == "after":
        if not e.sys.ok("systemctl", "start", e.sub("adapter")):
            print("adapter failed", file=sys.stderr)
            return 1
    try:
        facts = parse_facts((e.run_dir / "facts").read_text())
    except FileNotFoundError:
        facts = {}
    if m["kind"] == "tun" and m.get("routing") == "runner":
        for cmd in routes(e, facts):
            e.sys.run(*cmd)
    cfg = e.run_dir / "bridge.json"
    cfg.write_text(json.dumps(bridge_config(e, facts, drivers), indent=1))
    os.chmod(cfg, 0o644)
    e.sys.run("systemctl", "start", "--no-block", e.sub("bridge"))
    addr = "%s:%d" % (e.slot.ns, e.slot.port)
    if not wait_for(e, lambda: listening(e, addr), 15):
        print("bridge not listening on %s" % addr, file=sys.stderr)
        return 1
    print("%s up: SOCKS %s" % (e.id, addr))
    while True:
        if not ready(e):
            print("client no longer ready", file=sys.stderr)
            return 1
        for part in ("client", "bridge"):
            if e.sys.out("systemctl", "is-active", e.sub(part)).strip() != "active":
                print("%s exited" % part, file=sys.stderr)
                return 1
        if not forever:
            return 0
        e.sys.sleep(poll)


def teardown(e: Egress) -> None:
    for part in ("bridge", "client", "adapter"):
        e.sys.run("systemctl", "stop", "--no-block", e.sub(part), check=False)
    pids = e.sys.out("ip", "netns", "pids", e.ns).split()
    if pids:
        e.sys.run("kill", *pids, check=False)
        e.sys.sleep(0.5)
        pids = e.sys.out("ip", "netns", "pids", e.ns).split()
        if pids:
            e.sys.run("kill", "-9", *pids, check=False)
    w = wan(e.sys)
    for cmd in unplumbing(e, w):
        e.sys.run(*cmd, check=False)
    e.sys.run("rm", "-rf", str(e.run_dir), check=False)


def status(e: Egress) -> None:
    print("  slot:    %d  %s  bridge %s:%d" % (e.slot.index, e.slot.subnet, e.slot.ns, e.slot.port))
    print("  netns:   %s" % ("yes" if e.ns in e.sys.out("ip", "netns", "list").split() else "no"))
    for part in ("adapter", "client", "bridge"):
        print("  %-8s %s" % (part + ":", e.sys.out("systemctl", "is-active", e.sub(part)).strip()))
    if e.m.get("client"):
        print("  ready:   %s" % ("yes" if ready(e) else "no"))


def main(argv: list[str]) -> int:
    if argv[:1] == ["--check"]:
        roots = [Path(p) for p in argv[1:]] or [DRIVERS / p.name for p in DRIVERS.iterdir()]
        bad = 0
        for r in roots:
            try:
                load(r.name, r.parent)
                print("ok   %s" % r.name)
            except Invalid as ex:
                bad += 1
                print("bad  %s" % ex)
        return 1 if bad else 0
    if len(argv) != 2 or argv[1] not in ("setup", "supervise", "teardown", "status"):
        print(__doc__.strip().splitlines()[2], file=sys.stderr)
        return 2
    ident, action = argv
    try:
        m = load(ident)
        if m["kind"] == "port":
            raise Invalid("%s is a port on %s's bridge; it has no unit of its own"
                          % (ident, m["port"]["host"]))
        s = slot(ident, allocate=(action == "setup"))
        if s is None:
            raise Invalid("%s has no address slot yet; it has never been set up" % ident)
    except Invalid as ex:
        print(ex, file=sys.stderr)
        return 2
    e = Egress(m, s)
    try:
        if action == "setup":
            setup(e, installed())
        elif action == "supervise":
            return supervise(e, installed())
        elif action == "teardown":
            teardown(e)
        else:
            status(e)
    except RuntimeError as ex:
        print(ex, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
