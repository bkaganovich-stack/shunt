"""
The egresses Shunt can send tunnelled traffic through, and which one it uses.

Until 2.25 there were exactly two, hard-wired: AdGuard first, FPTN when
AdGuard was dead. The user's own cascade adds two more (AmneziaWG and
TrustTunnel to Riga -> Miami), and which of them should carry the house is
the user's decision, to be revisited as measurements come in. So the order is
data: a list in settings, edited on the page, and the fallback loop walks it.

Every egress looks the same from here: a plain SOCKS address. AdGuard's CLI
listens on loopback; FPTN, AmneziaWG and TrustTunnel each live in a network
namespace behind a bridge on its veth address (egress drivers,
egress_run.py). That uniformity is deliberate -- probes, xray and the
watchdog all speak to "the tunnel" the same way, whichever one it is.

Key-based servers (ss://, vless://, vmess://, trojan://) are egresses too, one
per key, with ids "key-<id>". Until 2.30 they were a separate list that only
carried traffic when no egress was on; now they sit in the same ladder. xray
itself is their client, so main.py gives each key a SOCKS inbound on loopback
(KEY_PORTS) that leads straight to that key's outbound -- and from here on a
key looks like any other egress.

Pure functions only; probing and applying live in main.py.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

EGRESS_DIR = Path("/opt/shunt/config/egress")
_HERE = Path(__file__).resolve().parent

# AdGuard is the one egress that is not a driver: its CLI is installed and
# configured on a page of its own and listens on loopback.
BUILTIN = {"adguard": {"label": "AdGuard VPN", "host": "127.0.0.1", "port": 1081}}
# Until the user says otherwise: AdGuard carries the house, the cascade is the
# first reserve (agreed 2026-10-12), FPTN the last. A driver installed later
# joins at the end of the list, switched off (step 5 of the drivers plan).
DEFAULT_ORDER = ["adguard", "amnezia", "trusttunnel", "fptn", "warp"]
CASCADE = ("amnezia", "trusttunnel")


# ── Drivers ─────────────────────────────────────────────────────────────────
# Every other egress is a driver (egress_run.py): a directory under
# /opt/shunt/drivers whose driver.json says what it is called, what it needs
# from the user (inputs) and how it is reached. Since 2.34 the catalog is read
# from those manifests, so a new driver appears here by being installed.

def _runner():
    """egress_run, from /opt/shunt/scripts on the gateway or src/scripts here."""
    try:
        import egress_run
    except ImportError:
        d = str(_HERE.parent / "scripts")
        if d not in sys.path:
            sys.path.insert(0, d)
        import egress_run
    return egress_run


def _drivers_root() -> Path:
    r = _runner()
    if r.DRIVERS.is_dir():
        return r.DRIVERS
    return _HERE.parent.parent / "drivers"       # a checkout: <repo>/drivers


def _mtime(p: Path) -> int:
    try:
        return p.stat().st_mtime_ns
    except OSError:
        return 0


def _slot(r, ident: str):
    """The driver's address slot if it has one; never allocates and never locks
    (the runner replaces the file whole, so a read sees one version or the other)."""
    if ident in r.FIXED:
        i, port = r.FIXED[ident]
        return r.Slot(i, port)
    try:
        i = json.loads(r._slots_file().read_text()).get(ident)
    except (OSError, ValueError, AttributeError):
        return None
    return r.Slot(i, r.PORT_BASE + i) if isinstance(i, int) else None


_CACHE: dict = {}


def drivers() -> dict:
    """Installed, user-facing drivers by id: their manifests, as validated by the runner."""
    r = _runner()
    root = _drivers_root()
    # Keyed on every manifest, not on the directory: replacing a driver.json
    # changes only its own times, and a driver whose directory appeared before
    # its manifest must show up once the manifest is written.
    manifests = sorted(root.glob("*/driver.json"))
    key = (str(root), tuple((str(d), _mtime(d)) for d in manifests))
    if _CACHE.get("drivers_key") != key:
        found = {}
        for d in manifests:
            try:
                m = r.load(d.parent.name, root)
            except r.Invalid:
                continue                       # a broken manifest is the runner's to report
            if not m.get("internal"):
                found[m["id"]] = m
        _CACHE.update(drivers_key=key, drivers=found)
    return _CACHE["drivers"]


def _entry(r, m: dict, all_: dict) -> dict:
    if m["kind"] == "port":
        p = m["port"]
        host = all_.get(p["host"])
        sl = _slot(r, p["host"]) if host else None
        # A port lives on its host driver's bridge and has no unit of its own:
        # it lives and dies with the host's.
        return {"label": m["label"], "host": sl.ns if sl else None, "port": p["port"],
                "via": p["host"], "tcp_only": True, "iface": "vd%d" % sl.index if sl else None,
                "driver": True}
    sl = _slot(r, m["id"])
    return {"label": m["label"], "host": sl.ns if sl else None, "port": sl.port if sl else None,
            "unit": "shunt-driver@%s.service" % m["id"], "iface": "vd%d" % sl.index if sl else None,
            "driver": True}


def fixed() -> dict:
    """AdGuard and every installed driver: every egress that is not a key."""
    r = _runner()
    ds = drivers()
    key = (_CACHE.get("drivers_key"), _mtime(r._slots_file()))
    if _CACHE.get("fixed_key") != key:
        out = dict(BUILTIN)
        for ident, m in ds.items():
            out[ident] = _entry(r, m, ds)
        _CACHE.update(fixed_key=key, fixed=out)
    return _CACHE["fixed"]


def __getattr__(name):
    # CATALOG was a literal until 2.34; it is the same mapping, now read from
    # the installed drivers each time it is asked for.
    if name == "CATALOG":
        return fixed()
    raise AttributeError(name)


def unit(ident: str) -> str | None:
    """The systemd unit that runs the egress, for a port its host's."""
    c = fixed().get(ident) or {}
    if c.get("via"):
        return unit(c["via"])
    return c.get("unit")


def ensure_slot(ident: str) -> None:
    """Give a driver its address before it is first switched on, so the page,
    xray and the watchdog know where it will listen before the runner starts."""
    m = drivers().get(ident)
    if m and m["kind"] != "port":
        _runner().slot(ident, allocate=True)


def _input_path(ident: str, inp: dict, base: Path) -> Path:
    return base / ident / inp.get("file", inp["key"])


def stored(inp: dict) -> bool:
    """An input kept in a root-only file rather than in settings.json."""
    return inp["type"] == "file" or bool(inp.get("secret"))


# ── Key-based servers ────────────────────────────────────────────────────────
KEY_PREFIX = "key-"
KEY_HOST = "127.0.0.1"
KEY_PORTS = range(11001, 12000)     # clear of 1080-1085 and every other listener
_SCHEMES = {"ss": "Shadowsocks", "vless": "VLESS", "vmess": "VMess", "trojan": "Trojan"}


def is_key(ident: str) -> bool:
    return isinstance(ident, str) and ident.startswith(KEY_PREFIX)


def key_protocol(key: str) -> str | None:
    """The protocol a key names by its scheme; None for anything else."""
    scheme = (key or "").strip().split("://", 1)[0].lower()
    return _SCHEMES.get(scheme) if "://" in (key or "") else None


def key_servers(settings: dict) -> list[dict]:
    return [k for k in (settings.get("vpn_servers") or []) if isinstance(k, dict) and k.get("id")]


def key_server(settings: dict, ident: str) -> dict | None:
    if not is_key(ident):
        return None
    sid = ident[len(KEY_PREFIX):]
    return next((k for k in key_servers(settings) if k["id"] == sid), None)


def free_key_port(settings: dict) -> int:
    used = {k.get("socks_port") for k in key_servers(settings)}
    return next(p for p in KEY_PORTS if p not in used)


def catalog(settings: dict) -> dict:
    """Every egress there is: AdGuard, the installed drivers and one per key."""
    out = dict(fixed())
    for k in key_servers(settings):
        out[KEY_PREFIX + k["id"]] = {"label": k.get("name") or key_protocol(k.get("key", "")) or "Ключ",
                                     "host": KEY_HOST, "port": k.get("socks_port"),
                                     "protocol": key_protocol(k.get("key", "")), "key": True}
    return out


def keepalive(ident: str) -> int | None:
    """
    Seconds between the watchdog's requests through the egress, for a driver
    whose client sends nothing while idle (TrustTunnel); None for the rest.
    """
    return ((drivers().get(ident) or {}).get("health") or {}).get("keepalive")


def label(settings: dict, ident: str) -> str:
    c = catalog(settings).get(ident)
    return c["label"] if c else ident


def order(settings: dict) -> list[str]:
    """
    The saved order, made whole: unknown ids dropped, missing ones appended --
    the usual ones in their usual places, then drivers installed since, then keys.
    """
    known = catalog(settings)
    saved = [e for e in (settings.get("egress_order") or []) if e in known]
    saved = list(dict.fromkeys(saved))
    rest = [e for e in DEFAULT_ORDER if e in known] + \
           [e for e in known if not is_key(e) and e not in DEFAULT_ORDER] + \
           [e for e in known if is_key(e)]
    return saved + [e for e in rest if e not in saved]


def configured(ident: str, base: Path | None = None) -> bool:
    """
    A driver is usable once every file it requires is in place (AmneziaWG's
    awg.conf, FPTN's token) -- the runner refuses to start it otherwise. A
    port rides its host. AdGuard and keys carry their own configuration.
    """
    base = base or EGRESS_DIR
    c = fixed().get(ident)
    if c and c.get("via"):
        return configured(c["via"], base)
    m = drivers().get(ident)
    if not m:
        return True
    return all(_input_path(ident, i, base).is_file()
               for i in m.get("inputs", []) if stored(i) and i.get("required"))


def enabled(settings: dict, ident: str, is_configured=None) -> bool:
    # Looked up at call time, not bound as a default: a default is captured
    # when the function is defined, and then no test and no caller could
    # substitute the filesystem check.
    is_configured = is_configured or configured
    if ident == "adguard":
        return bool((settings.get("adguard") or {}).get("enabled"))
    if ident == "fptn":
        return bool((settings.get("fptn") or {}).get("enabled"))
    if is_key(ident):
        k = key_server(settings, ident)
        return bool(k and k.get("enabled", True) and k.get("socks_port"))
    via = fixed().get(ident, {}).get("via")
    if via and not enabled(settings, via, is_configured):
        return False                      # its carrier is off: nothing to ride
    return bool((settings.get("egresses") or {}).get(ident, {}).get("enabled")) \
        and is_configured(ident)


def candidates(settings: dict, is_configured=None) -> list[str]:
    """Enabled egresses, best first. The first one is the primary."""
    return [e for e in order(settings) if enabled(settings, e, is_configured)]


def socks(settings: dict, ident: str) -> tuple[str, int]:
    """Where the egress listens. AdGuard and FPTN keep their own settings."""
    if is_key(ident):
        k = key_server(settings, ident) or {}
        return KEY_HOST, int(k.get("socks_port") or 0)
    own = settings.get(ident) if ident in ("adguard", "fptn") else None
    c = fixed()[ident]
    if isinstance(own, dict):
        return own.get("socks_host", c["host"]), int(own.get("socks_port", c["port"]))
    # A driver never set up has no address yet; nothing listens at port 0.
    return c["host"] or "127.0.0.1", int(c["port"] or 0)


def outbound(settings: dict, ident: str) -> dict:
    """A SOCKS outbound to the egress. Keys are not reached this way: main.py
    builds their outbound from the key itself (parse_key)."""
    host, port = socks(settings, ident)
    return {"protocol": "socks", "tag": "proxy",
            "settings": {"servers": [{"address": host, "port": port}]}}


def active(settings: dict, is_configured=None) -> str | None:
    """
    The egress traffic goes through now: the one the fallback loop chose, if
    it is still enabled, else the primary. None when no egress is enabled --
    the caller then falls back to the legacy key-based servers.
    """
    cands = candidates(settings, is_configured)
    if not cands:
        return None
    chosen = settings.get("egress_active")
    return chosen if chosen in cands else cands[0]


def decide(settings: dict, alive, fails: int, threshold: int = 3,
           is_configured=None) -> tuple[str | None, int, str]:
    """
    One step of the fallback ladder. `alive(ident)` probes an egress.

    Returns (egress to use, new primary-failure count, action), where action is
    one of: "stay", "restore" (back to the primary), "switch" (to a reserve),
    "direct" (no tunnel works; the caller routes direct), "none" (nothing
    enabled).

    The primary always wins when alive. While it is dead, the first live
    reserve in the user's order is used -- re-checked every step, so a better
    reserve that recovers takes over from a worse one. A brief hiccup moves
    nothing: the primary must fail `threshold` steps in a row (~3 min) first,
    because a watchdog restart of AdGuard looks exactly like a short outage.
    """
    cands = candidates(settings, is_configured)
    if not cands:
        return None, 0, "none"
    primary, current = cands[0], active(settings, is_configured)
    if alive(primary):
        return primary, 0, ("stay" if current == primary and not settings.get("fallback_saved_profile")
                            else "restore")
    fails += 1
    if fails < threshold:
        return current, fails, "stay"
    for reserve in cands[1:]:
        if alive(reserve):
            # Leaving a direct fallback is a switch even onto the same egress:
            # the profile the house had has to come back with it.
            stay = reserve == current and not settings.get("fallback_saved_profile")
            return reserve, fails, ("stay" if stay else "switch")
    return current, fails, "direct"


# ── Per-egress parameters, kept apart from the server-issued configuration ──
# A config re-issued by the cascade server must not silently drop what the user
# tuned by hand (MTU, I1), so those live in settings and are applied over the
# file each time the egress starts (egress_config.py), never written into it.
_I1_RE = None


def clean_params(ident: str, data: dict) -> dict:
    """Validate parameters for one egress; raises ValueError in the user's words."""
    import re
    global _I1_RE
    if not isinstance(data, dict):
        raise ValueError("Параметры должны быть объектом")
    if ident == "amnezia":
        out = {}
        mtu = data.get("mtu")
        if mtu not in (None, ""):
            try:
                mtu = int(mtu)
            except (TypeError, ValueError):
                raise ValueError("MTU — целое число") from None
            if not 1280 <= mtu <= 1500:
                raise ValueError("MTU должен быть от 1280 до 1500")
            out["mtu"] = mtu
        i1 = data.get("i1")
        if i1 is not None:
            if not isinstance(i1, dict) or not isinstance(i1.get("enabled"), bool):
                raise ValueError("I1: укажите, включён ли он")
            value = str(i1.get("value") or "").strip()
            _I1_RE = _I1_RE or re.compile(r"^(<(b 0x[0-9a-fA-F]+|r \d{1,4}|rc \d{1,4}|rd \d{1,4}|c|t)>)+$")
            if value and (len(value) > 4000 or not _I1_RE.match(value.replace("> <", "><"))):
                raise ValueError("I1 не похож на сигнатуру AmneziaWG: ожидаются теги вида <b 0x…><r 8>")
            if i1["enabled"] and not value:
                raise ValueError("Чтобы включить I1, задайте его значение")
            out["i1"] = {"enabled": i1["enabled"], "value": value}
        return out
    if ident == "trusttunnel":
        out = {}
        if data.get("protocol") is not None:
            if data["protocol"] not in ("http2", "http3"):
                raise ValueError("Протокол: http2 или http3")
            out["protocol"] = data["protocol"]
        if data.get("anti_dpi") is not None:
            if not isinstance(data["anti_dpi"], bool):
                raise ValueError("anti-DPI: да или нет")
            out["anti_dpi"] = data["anti_dpi"]
        return out
    m = drivers().get(ident)
    if m and plain_inputs(m):
        return _clean_driver_params(m, data)
    raise ValueError("У этого выхода нет отдельных параметров")


def plain_inputs(m: dict) -> list[dict]:
    """
    The inputs the page edits as parameters (kept in settings.json). Inputs
    with a file of their own are left where an older Shunt kept them --
    FPTN's server is chosen on its own page and written to fptn-server.
    """
    return [i for i in m.get("inputs", []) if not stored(i) and "file" not in i]


def _clean_driver_params(m: dict, data: dict) -> dict:
    """
    Parameters of any driver, by its inputs. Only the keys sent are returned;
    None (or "") means back to the driver's default.
    """
    by_key = {i["key"]: i for i in plain_inputs(m)}
    out = {}
    for k, v in data.items():
        inp = by_key.get(k)
        if inp is None:
            raise ValueError("У этого выхода нет параметра %s" % k)
        name = inp.get("label") or k
        t = inp["type"]
        if v is None or v == "":
            out[k] = None
        elif t == "text":
            if not isinstance(v, str) or len(v) > 500 or "\n" in v:
                raise ValueError("%s: одна строка, не длиннее 500 знаков" % name)
            out[k] = v.strip()
        elif t == "int":
            try:
                v = int(v)
            except (TypeError, ValueError):
                raise ValueError("%s — целое число" % name) from None
            if ("min" in inp and v < inp["min"]) or ("max" in inp and v > inp["max"]):
                raise ValueError("%s: от %s до %s" % (name, inp.get("min", "…"), inp.get("max", "…")))
            out[k] = v
        elif t == "bool":
            if not isinstance(v, bool):
                raise ValueError("%s: да или нет" % name)
            out[k] = v
        elif t == "choice":
            if v not in inp["choices"]:
                raise ValueError("%s: одно из %s" % (name, ", ".join(inp["choices"])))
            out[k] = v
        elif t == "json":
            if len(json.dumps(v)) > 20000:
                raise ValueError("%s: слишком большое значение" % name)
            out[k] = v
        else:
            raise ValueError("%s не задаётся как параметр" % name)
    return out


def params(settings: dict, ident: str) -> dict:
    return dict((settings.get("egresses") or {}).get(ident, {}).get("params") or {})


def _rule_sources(settings: dict) -> list[tuple[str, dict]]:
    return [(k, v) for k, v in (settings.get("profile_overrides") or {}).items()] + \
           [(k, (v or {}).get("config") or {}) for k, v in (settings.get("custom_profiles") or {}).items()]


def unpin(settings: dict, ident: str) -> int:
    """Send rules pinned to an egress that is going away through the tunnel instead."""
    route, n = "egress:" + ident, 0
    for _, cfg in _rule_sources(settings):
        for r in cfg.get("custom_rules") or []:
            if r.get("route") == route:
                r["route"] = "tunnel"
                n += 1
    return n


def pinned_rules(settings: dict, ident: str) -> list[dict]:
    """Profile rules that name this egress, per profile: what switching it off affects."""
    route = "egress:" + ident
    out = []
    for pid, cfg in _rule_sources(settings):
        n = sum(1 for r in (cfg.get("custom_rules") or []) if r.get("route") == route)
        if n:
            out.append({"profile": pid, "name": cfg.get("name") or pid, "count": n})
    return out
