#!/usr/bin/env python3
"""Shunt — web management interface."""

import asyncio, base64, fcntl, hashlib, hmac, io, ipaddress, json, os, pty
import re, secrets, shutil, signal, socket, struct, subprocess, tarfile, tempfile, termios, time
import urllib.parse, urllib.request
import uuid as _uuid_mod
import copy
import threading
from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Optional

VERSION = "2.35.0~beta2"

# ── Bootstrap db + features (import before app creation) ─────────────────────
import db as _db
import features as _ft
import sources as _src
import netpath as _np
import inbound as _in
import dnspath as _dns
import geosite as _geo
import dnssplit as _dsplit
import blockprobe as _bp
import components as _components
import freezewatch as _fw
import egresses as _eg
import dnsnames as _dnames
import profiles as _profiles
import remote_access as _ra

import uvicorn
from fastapi import FastAPI, HTTPException, Depends, Request, Response, UploadFile, File, WebSocket, WebSocketDisconnect
from fastapi.responses import (HTMLResponse, JSONResponse, StreamingResponse,
                               FileResponse)
import mimetypes
from pydantic import BaseModel

# ── Paths ─────────────────────────────────────────────────────────────────────
BASE      = Path("/opt/shunt")
CFG_DIR   = BASE / "config"
SNAP_DIR  = CFG_DIR / "snapshots"
SCRIPT    = BASE / "scripts"
LOGS      = BASE / "logs"
STATIC    = BASE / "web" / "static"
SETTINGS  = CFG_DIR / "settings.json"
XCFG      = CFG_DIR / "xray.json"
GEOSITE_DAT = CFG_DIR / "geosite.dat"
GEOIP_DAT   = CFG_DIR / "geoip.dat"
SINGBOX_CFG = Path("/etc/sing-box/config.json")   # managed for the SOCKS proxy toggle
SINGBOX_BIN = "/usr/bin/sing-box"
PROXY_TAG   = "socks-tg"                            # SOCKS inbound tag owned by the Proxy UI
DNS_CONF  = Path("/etc/dnsmasq.d/shunt.conf")

MAX_SNAPSHOTS   = 15
ALERT_LOG_SIZE  = 100   # keep last N alert events in memory

# Wire features module paths after BASE is defined
def _wire_features() -> None:
    _db.set_db_path(CFG_DIR / "shunt.db")
    _ft.BASE    = BASE
    _ft.CFG_DIR = CFG_DIR

# ── Default settings (v1.6) ────────────────────────────────────────────────────
DEFAULT_SETTINGS: dict = {
    "version":      "1.6.0",
    "auth":         {"username": "admin",
                     "password_hash": hashlib.sha256(b"admin").hexdigest()},
    # Key-based servers (ss/vless/vmess/trojan), each an egress "key-<id>" in
    # the ladder (egresses.py). vpn_key and active_vpn_id are read only by the
    # migration below.
    "vpn_key":      None,       # DEPRECATED — migrated into vpn_servers
    "vpn_servers":  [],         # [{id, name, key, enabled, socks_port, prev_key?}]
    "active_vpn_id": None,      # DEPRECATED — the ladder decides
    "profile":      "all_except_ru",
    "geo_updated":  None,
    "force_aaplimg_vpn": True,
    # Conferencing media (Zoom, Teams) leaves without the tunnel. See
    # REALTIME_DOMAINS for why; turn off if an exit country is needed for them.
    "realtime_direct":   True,
    # Inbound forwards. Empty by default and it stays empty until somebody
    # decides otherwise: the WAN is closed, which is where a gateway belongs.
    "inbound":           [],
    "custom_rules": {"always_direct": [], "always_vpn": []},
    # Devices: keyed by MAC (or "ip:A.B.C.D" when MAC unavailable)
    # {"aa:bb:cc:dd:ee:ff": {"name":"...", "policy":"inherit", "ips":[]}}
    "devices":      {},
    "device_names": {},         # DEPRECATED — migrated into devices on load
    # DNS config (drives dnsmasq)
    "dns": {
        "upstream":     ["192.168.50.1"],
        "upstream_ru":  [],          # split-DNS: upstream for names routed direct (dnssplit.py)
        "cache_size":   1000,
        "local_records": [],         # [{"hostname":"x.local","ip":"1.2.3.4"}]
    },
    # Alerts
    "alerts": {
        "enabled":      False,
        "webhook_url":  "",
        # "attention" is the one that would have mattered in September: the
        # gateway knew, and told only a log file.
        "events":       ["attention", "vpn_down", "config_rollback",
                         "geo_update_failed", "disk_high",
                         "all_vpn_unavailable", "login_failed"],
        "cooldown_min": 30,
    },
    # v1.6 additions ─────────────────────────────────────────────────────────
    # Device groups: [{id, name, description, routing_policy, devices:[keys]}]
    "groups":        [],
    # Subscriptions: [{id, name, url, type, enabled, schedule, last_update,
    #                  last_error, rule_count}]
    "subscriptions": [],
    # Self-update. Off by default: installing whatever appears on GitHub without
    # anyone looking is a delegation of trust, not a convenience setting.
    "updates": {"auto": False},
    # Adblock DNS
    "adblock": {
        "enabled":         False,
        "use_starter_list": True,
        "custom_rules":    [],
        "allowlist":       [],
    },
    # Scheduler tasks: [{id, name, type, enabled, schedule, last_run_ts,
    #                    last_result, last_error}]
    "scheduler_tasks": [],
    # What the block probe has found, and how it looks for it. The interval is
    # deliberately NOT here: it belongs to a scheduler task like every other
    # recurring job, so "check daily" and "check weekly" are the same control
    # the household already has for geo updates rather than a second one.
    "discovered": [],
    "probe": {"enabled": True, "limit": 40, "min_streak": 2,
              "window_hours": 168, "timeout": 12},
    # Terminal mode
    "terminal": {
        "mode":             "full",  # disabled|diagnostic|allowlist|full
        "allowlist_extra":  [],
    },
    # Analytics
    "analytics": {
        "enabled":         True,
        "retention_days":  30,
    },
    # SOCKS proxy (a sing-box inbound; lets a device route selected apps
    # through the gateway/VPN, e.g. Telegram on the phone). Live state is read
    # from the sing-box config; this mirror is kept for export/record.
    "proxy": {
        "enabled":          False,
        "port":             1080,
        "restrict_to_home": False,   # bind to the Home-LAN ip instead of 0.0.0.0
        "auth": {"enabled": False, "username": "", "password": ""},
    },
    # AdGuard VPN egress: when enabled, the xray proxy outbound becomes a SOCKS
    # outbound to the local adguardvpn-cli (127.0.0.1:1081) instead of the VPN-server
    # shadowsocks/vless key. Keeps this regen-safe across build_xray_config().
    "adguard": {"enabled": False, "socks_host": "127.0.0.1", "socks_port": 1081,
                "post_quantum": False},
    # The egresses beyond AdGuard and FPTN (egresses.py): the own cascade's
    # AmneziaWG and TrustTunnel, off until the server has issued a config and
    # someone turns them on. egress_order is the fallback ladder, best first;
    # empty means egresses.DEFAULT_ORDER.
    "egresses": {"amnezia": {"enabled": False}, "trusttunnel": {"enabled": False}},
    "egress_order": [],
    # Update history stored in SQLite; this just holds last-check cache
    "update_cache": {},
}

# ── In-memory alert state ──────────────────────────────────────────────────────
_alert_last_sent: dict[str, float] = {}   # event_type → timestamp
_alert_log:       list[dict]        = []  # recent alert events
_login_fail_count: dict[str, int]   = {}  # ip → consecutive failures

# ── Settings helpers ───────────────────────────────────────────────────────────
def _migrate_settings(s: dict) -> dict:
    """Upgrade settings from any previous version to current schema."""
    # v1.4 → v1.5: vpn_key → vpn_servers
    if s.get("vpn_key") and not s.get("vpn_servers"):
        srv_id = str(_uuid_mod.uuid4())
        s["vpn_servers"] = [{
            "id": srv_id, "name": "Server 1",
            "key": s["vpn_key"], "enabled": True, "priority": 1,
            "last_status": "unknown", "latency_ms": None, "last_checked": None,
        }]
        s["active_vpn_id"] = srv_id
    # 2.30: keys are egresses in the ladder. The vpn_key copy is dropped once
    # migrated -- kept, it brought deleted servers back on the next load. The
    # server that was active goes first among the keys, so a house that ran
    # on keys alone keeps the same primary; each key gets its loopback port.
    if s.get("vpn_servers"):
        s["vpn_key"] = None
        servers = [x for x in s["vpn_servers"] if isinstance(x, dict) and x.get("id")]
        active_id = s.get("active_vpn_id")
        servers.sort(key=lambda x: x.get("id") != active_id)
        seen = set()
        for x in servers:
            # The id ends up in the page's markup; anything but letters,
            # digits and dashes is replaced (nothing can be pinned to it yet).
            if not re.fullmatch(r"[A-Za-z0-9-]{1,36}", str(x["id"])):
                x["id"] = _uuid_mod.uuid4().hex[:8]
            port = x.get("socks_port")
            if not isinstance(port, int) or port in seen or port not in _eg.KEY_PORTS:
                x["socks_port"] = next(p for p in _eg.KEY_PORTS if p not in seen)
            seen.add(x["socks_port"])
            x.setdefault("enabled", True)
        s["vpn_servers"] = servers
    s["active_vpn_id"] = None

    # v1.4 → v1.5: device_names → devices
    if s.get("device_names") and not s.get("devices"):
        s["devices"] = {}
        for ip, name in s["device_names"].items():
            key = f"ip:{ip}"
            s["devices"][key] = {"name": name, "policy": "inherit", "ips": [ip]}

    # Fill missing keys from defaults
    for k, v in DEFAULT_SETTINGS.items():
        s.setdefault(k, v)
    # Deep-merge nested dicts
    for nested_key in ("dns", "alerts", "adblock", "terminal", "analytics", "proxy", "adguard", "updates"):
        if nested_key not in s:
            s[nested_key] = dict(DEFAULT_SETTINGS[nested_key])
        else:
            for k, v in DEFAULT_SETTINGS[nested_key].items():
                s[nested_key].setdefault(k, v)
    s.setdefault("version", VERSION)
    s["custom_rules"].setdefault("always_direct", [])
    s["custom_rules"].setdefault("always_vpn", [])
    for _k in ("always_direct", "always_vpn"):
        s["custom_rules"][_k] = _norm_rules(s["custom_rules"][_k])
    return s

def load_settings() -> dict:
    if SETTINGS.exists():
        try:
            s = json.loads(SETTINGS.read_text())
        except Exception:
            s = {}
        return _migrate_settings(s)
    return _migrate_settings(dict(DEFAULT_SETTINGS))

def save_settings(s: dict) -> None:
    CFG_DIR.mkdir(parents=True, exist_ok=True)
    SETTINGS.write_text(json.dumps(s, indent=2))

def load_secret(path: Path = None) -> str:
    """
    The key every session cookie is signed with.

    It used to fall back to the literal "shunt-default-secret" when the file was
    missing. Nothing failed in that case -- the gateway came up, the interface
    worked, and every token on it could be forged by anyone who had read the
    source. A silent downgrade to a published key is the worst shape a security
    default can take, because the only symptom is that there is no symptom.

    Missing now means generate, not substitute. If the new key cannot be
    persisted it is kept in memory: sessions then end at the next restart, which
    is an inconvenience, where a shared constant is a way in.
    """
    path = path or (BASE / ".secret")
    try:
        val = path.read_text().strip()
        if val:
            # A key others can read is not a key. Repaired rather than reported,
            # because the only person who would see a report is the attacker.
            try:
                if path.stat().st_mode & 0o077:
                    path.chmod(0o600)
            except OSError:
                pass
            return val
    except OSError:
        pass
    val = secrets.token_hex(32)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(val + "\n")
        path.chmod(0o600)
    except OSError:
        pass          # in memory only; safe, just not durable
    return val


SECRET = load_secret()


# ── Passwords ──────────────────────────────────────────────────────────────────
PBKDF2_ROUNDS = 200_000


def hash_password(pw: str, salt: bytes = None) -> str:
    """Salted and slow. Plain SHA-256 is neither, and a gateway's password is
    the only thing between a stranger on the LAN and its routing."""
    salt = salt or secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, PBKDF2_ROUNDS)
    return "pbkdf2$%d$%s$%s" % (PBKDF2_ROUNDS, salt.hex(), dk.hex())


def verify_password(pw: str, stored: str) -> bool:
    """
    True if this password matches what is stored, in either format.

    The old format is still accepted because every settings.json in existence
    holds one, and refusing it would lock the household out of its own gateway
    to make a point. Logging in with one upgrades it in place.
    """
    stored = (stored or "").strip()
    if stored.startswith("pbkdf2$"):
        try:
            _, rounds, salt_hex, want = stored.split("$", 3)
            dk = hashlib.pbkdf2_hmac("sha256", pw.encode(),
                                     bytes.fromhex(salt_hex), int(rounds))
            return hmac.compare_digest(dk.hex(), want)
        except (ValueError, TypeError):
            return False
    return hmac.compare_digest(hashlib.sha256(pw.encode()).hexdigest(), stored)


def is_legacy_hash(stored: str) -> bool:
    return not (stored or "").strip().startswith("pbkdf2$")


# ── Auth ───────────────────────────────────────────────────────────────────────
# The signing key is the secret mixed with the stored password hash, so changing
# the password ends every session that exists -- including the one an intruder
# is holding, which is the entire reason somebody changes a password in a hurry.
# Cached against settings.json's mtime: this runs on every request, and reading
# and parsing the file each time would put the whole interface behind a disk.
_sign_key: tuple = (None, None)


def signing_key() -> bytes:
    global _sign_key
    try:
        stamp = SETTINGS.stat().st_mtime_ns
    except OSError:
        stamp = 0
    if _sign_key[0] != stamp:
        try:
            pwh = json.loads(SETTINGS.read_text())["auth"]["password_hash"]
        except (OSError, ValueError, KeyError, TypeError):
            pwh = ""
        _sign_key = (stamp, hmac.new(SECRET.encode(), str(pwh).encode(),
                                     hashlib.sha256).digest())
    return _sign_key[1]


def make_token(user: str) -> str:
    exp = int(time.time()) + 86400
    payload = f"{user}:{exp}"
    sig = hmac.new(signing_key(), payload.encode(), hashlib.sha256).hexdigest()
    return base64.urlsafe_b64encode(f"{payload}:{sig}".encode()).decode()

def verify_token(tok: str) -> Optional[str]:
    try:
        decoded = base64.urlsafe_b64decode(tok + "==").decode()
        user, exp, sig = decoded.rsplit(":", 2)
        if int(exp) < int(time.time()):
            return None
        expected = hmac.new(signing_key(), f"{user}:{exp}".encode(),
                            hashlib.sha256).hexdigest()
        return user if hmac.compare_digest(sig, expected) else None
    except Exception:
        return None

def auth_dep(req: Request) -> str:
    tok = req.cookies.get("token") or req.headers.get("X-Token", "")
    user = verify_token(tok)
    if not user:
        raise HTTPException(401, "Unauthorized")
    return user

# ── VPN Key Parsing ────────────────────────────────────────────────────────────
def _b64d(s: str) -> str:
    pad = (4 - len(s) % 4) % 4
    return base64.b64decode(s + "=" * pad).decode()

def parse_key(key: str):
    k = key.strip()
    if k.startswith("ss://"):     return _parse_ss(k)
    if k.startswith("vless://"):  return _parse_vless(k)
    if k.startswith("vmess://"):  return _parse_vmess(k)
    if k.startswith("trojan://"): return _parse_trojan(k)
    raise ValueError(f"Unknown protocol in: {k[:30]}")

def _sockopt():       return {"mark": 255}
def _proxy_sockopt(): return {"mark": 255, "tcpKeepAliveIdle": 30, "tcpKeepAliveInterval": 15}

def mask_key(key: str) -> str:
    """Return a masked version of a VPN key safe for display."""
    if not key:
        return ""
    try:
        if "@" in key:
            # Show protocol and server only
            at = key.rfind("@")
            host_part = key[at+1:]
            proto = key.split("://")[0] if "://" in key else "??"
            return f"{proto}://***@{host_part}"
        return key[:8] + "***"
    except Exception:
        return "***"

def _parse_ss(uri: str):
    uri = uri[5:]; name = ""
    if "#" in uri:
        uri, name = uri.rsplit("#", 1); name = urllib.parse.unquote(name)
    if "@" not in uri:
        uri = _b64d(uri)
    user, hostport = uri.rsplit("@", 1)
    try:
        user = _b64d(user)
    except Exception:
        pass
    method, password = user.split(":", 1)
    host, port = hostport.rsplit(":", 1)
    ob = {"protocol": "shadowsocks", "tag": "proxy",
          "settings": {"servers": [{"address": host, "port": int(port),
                                    "method": method, "password": password}]},
          "streamSettings": {"network": "tcp", "sockopt": _proxy_sockopt()}}
    return ob, {"name": name or f"{host}:{port}", "server": host,
                "port": int(port), "protocol": "Shadowsocks"}

def _parse_vless(uri: str):
    uri = uri[8:]; name = ""
    if "#" in uri:
        uri, name = uri.rsplit("#", 1); name = urllib.parse.unquote(name)
    uuid, rest = uri.split("@", 1)
    hostport, qs = (rest.split("?", 1) + [""])[:2]
    host, port = hostport.rsplit(":", 1)
    p = dict(urllib.parse.parse_qsl(qs))
    net = p.get("type", "tcp"); sec = p.get("security", "none")
    ss = {"network": net, "sockopt": _proxy_sockopt()}
    if sec == "tls":
        ss["security"] = "tls"
        ss["tlsSettings"] = {"serverName": p.get("sni", host),
                             "allowInsecure": p.get("allowInsecure", "0") == "1"}
    elif sec == "reality":
        ss["security"] = "reality"
        ss["realitySettings"] = {"serverName": p.get("sni", host),
                                  "publicKey": p.get("pbk", ""),
                                  "shortId": p.get("sid", ""),
                                  "fingerprint": p.get("fp", "chrome")}
    if net == "ws":
        ss["wsSettings"] = {"path": p.get("path", "/"), "headers": {"Host": p.get("host", host)}}
    elif net == "grpc":
        ss["grpcSettings"] = {"serviceName": p.get("serviceName", "")}
    ob = {"protocol": "vless", "tag": "proxy",
          "settings": {"vnext": [{"address": host, "port": int(port),
                                   "users": [{"id": uuid, "encryption": "none",
                                              "flow": p.get("flow", "")}]}]},
          "streamSettings": ss}
    return ob, {"name": name or f"{host}:{port}", "server": host,
                "port": int(port), "protocol": "VLESS"}

def _parse_vmess(uri: str):
    d = json.loads(_b64d(uri[8:]))
    host = d.get("add", ""); port = int(d.get("port", 443))
    net = d.get("net", "tcp"); tls_val = d.get("tls", "")
    ss = {"network": net, "sockopt": _proxy_sockopt()}
    if tls_val == "tls":
        ss["security"] = "tls"; ss["tlsSettings"] = {"serverName": d.get("sni", host)}
    if net == "ws":
        ss["wsSettings"] = {"path": d.get("path", "/"), "headers": {"Host": d.get("host", host)}}
    ob = {"protocol": "vmess", "tag": "proxy",
          "settings": {"vnext": [{"address": host, "port": port,
                                   "users": [{"id": d.get("id", ""),
                                              "alterId": int(d.get("aid", 0)),
                                              "security": d.get("scy", "auto")}]}]},
          "streamSettings": ss}
    return ob, {"name": d.get("ps", f"{host}:{port}"), "server": host,
                "port": port, "protocol": "VMess"}

def _parse_trojan(uri: str):
    uri = uri[9:]; name = ""
    if "#" in uri:
        uri, name = uri.rsplit("#", 1); name = urllib.parse.unquote(name)
    password, rest = uri.split("@", 1)
    hostport, qs = (rest.split("?", 1) + [""])[:2]
    host, port = hostport.rsplit(":", 1)
    p = dict(urllib.parse.parse_qsl(qs))
    ob = {"protocol": "trojan", "tag": "proxy",
          "settings": {"servers": [{"address": host, "port": int(port), "password": password}]},
          "streamSettings": {"network": "tcp", "security": "tls",
                             "tlsSettings": {"serverName": p.get("sni", host)},
                             "sockopt": _proxy_sockopt()}}
    return ob, {"name": name or f"{host}:{port}", "server": host,
                "port": int(port), "protocol": "Trojan"}

# ── ARP helpers ────────────────────────────────────────────────────────────────
def get_arp_table() -> list[dict]:
    """Read ARP table; merge IPv4+IPv6 by MAC. Return [{ip, mac, state}...]."""
    try:
        r = subprocess.run(["ip", "neigh", "show"], capture_output=True, text=True, timeout=5)
        devices: dict[str, dict] = {}  # mac → {ips:set, mac, state}
        ip_only: dict[str, dict] = {}  # ip → entry (for MAC-less entries)
        seen_ips: set[str] = set()
        for line in r.stdout.strip().splitlines():
            parts = line.split()
            if len(parts) < 2: continue
            ip_str = parts[0]
            try:
                ipaddress.ip_address(ip_str)
            except ValueError:
                continue
            if ip_str in seen_ips:
                continue
            seen_ips.add(ip_str)
            mac = state = ""
            for i, p in enumerate(parts):
                if p == "lladdr" and i + 1 < len(parts):
                    mac = parts[i + 1].lower()
                if p in ("REACHABLE", "STALE", "DELAY", "FAILED", "NOARP", "PERMANENT"):
                    state = p
            if state == "FAILED":
                continue
            if mac:
                if mac not in devices:
                    devices[mac] = {"mac": mac, "ips": set(), "state": state}
                devices[mac]["ips"].add(ip_str)
                # prefer REACHABLE state
                if state == "REACHABLE":
                    devices[mac]["state"] = state
            else:
                ip_only[ip_str] = {"mac": "", "ips": {ip_str}, "state": state}
        result = []
        for mac, d in devices.items():
            result.append({"mac": mac, "ips": sorted(d["ips"]), "state": d["state"]})
        for ip, d in ip_only.items():
            result.append({"mac": "", "ips": [ip], "state": d["state"]})
        return result
    except Exception:
        return []

def arp_ip_to_mac() -> dict[str, str]:
    """Return {ip: mac} mapping from current ARP table."""
    m: dict[str, str] = {}
    for entry in get_arp_table():
        if entry["mac"]:
            for ip in entry["ips"]:
                m[ip] = entry["mac"]
    return m

def get_devices_merged(settings: dict) -> list[dict]:
    """Return merged device list: ARP + stored names/policies."""
    stored = settings.get("devices", {})
    arp = get_arp_table()
    result = []
    # Build set of MACs from ARP
    seen_keys: set[str] = set()
    for entry in arp:
        key = entry["mac"] if entry["mac"] else f"ip:{entry['ips'][0]}"
        seen_keys.add(key)
        d = stored.get(key, {})
        result.append({
            "key":    key,
            "mac":    entry["mac"],
            "ips":    entry["ips"],
            "state":  entry["state"],
            "name":   d.get("name", ""),
            "policy": d.get("policy", "inherit"),
        })
    # Add stored devices not in current ARP (offline devices)
    for key, d in stored.items():
        if key not in seen_keys:
            result.append({
                "key":    key,
                "mac":    "" if key.startswith("ip:") else key,
                "ips":    d.get("ips", []),
                "state":  "OFFLINE",
                "name":   d.get("name", ""),
                "policy": d.get("policy", "inherit"),
            })
    return result

# ── Custom Rules Validation ────────────────────────────────────────────────────
_DOMAIN_RE = re.compile(
    r'^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)*'
    r'[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?$'
)

def validate_custom_rule(rule: str) -> tuple[bool, str]:
    rule = rule.strip()
    if not rule:    return False, "Empty rule"
    if len(rule) > 512: return False, "Rule too long"
    for prefix in ("domain:", "full:", "keyword:", "regexp:"):
        if rule.startswith(prefix):
            value = rule[len(prefix):]
            if not value: return False, f"Empty value after {prefix}"
            if prefix == "regexp:":
                try:   re.compile(value)
                except re.error as e: return False, f"Invalid regexp: {e}"
            return True, ""
    try:
        ipaddress.ip_network(rule, strict=False); return True, ""
    except ValueError:
        pass
    if _DOMAIN_RE.match(rule): return True, ""
    return False, f"Invalid rule '{rule}'"

def _custom_rule_to_xray(rule: str) -> tuple[str, str]:
    rule = rule.strip()
    for prefix in ("domain:", "full:", "keyword:", "regexp:"):
        if rule.startswith(prefix): return "domain", rule
    try:
        net = ipaddress.ip_network(rule, strict=False); return "ip", str(net)
    except ValueError:
        pass
    return "domain", f"domain:{rule}"

def _norm_rules(rules) -> list[dict]:
    """
    Custom rules as {rule, enabled}, whichever form they were stored in.

    They used to be plain strings, so the only way to stop one applying was to
    delete it -- which loses the rule and the reason it was written. That is a
    bad trade when the question is "is this still needed": the honest way to
    find out is to switch it off, watch, and switch it back. Port forwards have
    had an `enabled` flag since 2.8.0 for exactly this reason, so this is the
    house form rather than a new idea.

    Strings are still accepted and still mean enabled, because a settings.json
    written by any earlier version is full of them and a rule that silently
    stopped applying after an upgrade would be the worst possible way to
    introduce a switch.
    """
    out = []
    for r in rules or []:
        if isinstance(r, dict):
            text = str(r.get("rule", "")).strip()
            if text:
                out.append({"rule": text, "enabled": bool(r.get("enabled", True))})
        elif isinstance(r, str) and r.strip():
            out.append({"rule": r.strip(), "enabled": True})
    return out


def _enabled_rules(rules) -> list[str]:
    return [r["rule"] for r in _norm_rules(rules) if r["enabled"]]


def _rules_to_xray_entry(rules, outbound: str) -> list[dict]:
    # Only what is switched on reaches the datapath. A rule switched off in the
    # interface must not be on the wire -- the same sentence as for inbound.
    rules = _enabled_rules(rules)
    if not rules: return []
    domain_vals, ip_vals = [], []
    for r in rules:
        kind, val = _custom_rule_to_xray(r)
        if kind == "domain": domain_vals.append(val)
        else:                ip_vals.append(val)
    result = []
    if domain_vals: result.append({"type": "field", "domain": domain_vals, "outboundTag": outbound})
    if ip_vals:     result.append({"type": "field", "ip":     ip_vals,     "outboundTag": outbound})
    return result

# ── Device Policy → Xray Rules ─────────────────────────────────────────────────
DEVICE_POLICIES = ("inherit", "blocked_only", "all_except_ru", "all", "always_direct", "always_vpn")

def _device_policy_rules(ips: list[str], policy: str, final: str, settings=None) -> list[dict]:
    if policy == "inherit" or not ips:
        return []
    if policy in ("always_direct", "always_vpn"):
        return [{"type": "field", "source": sorted(set(ips)), "network": "tcp,udp", "outboundTag": "direct" if policy == "always_direct" else final, "_reason": "device:" + policy}]
    return [dict(r, source=sorted(set(ips))) for r in _profile_rules(settings or {}, policy, final)]

def _build_device_rules(settings: dict, final: str) -> list[dict]:
    """Build all per-device xray routing rules from stored device policies."""
    rules: list[dict] = []
    stored = settings.get("devices", {})
    # Build MAC→IPs from current ARP for REACHABLE/STALE devices
    arp = get_arp_table()
    arp_by_key: dict[str, list[str]] = {}
    for entry in arp:
        key = entry["mac"] if entry["mac"] else f"ip:{entry['ips'][0]}"
        arp_by_key[key] = entry["ips"]

    for key, d in stored.items():
        policy = d.get("policy", "inherit")
        if policy == "inherit": continue
        # Prefer live ARP IPs; fall back to stored IPs
        ips = arp_by_key.get(key, d.get("ips", []))
        if not ips: continue
        rules.extend(_device_policy_rules(ips, policy, final, settings))
    return rules

def _build_subscription_rules(settings: dict, final: str) -> list[dict]:
    """Inject subscription rules into xray config."""
    sub_rules = _db.get_all_subscription_rules_by_type(settings)
    result: list[dict] = []
    # direct subscriptions
    for r in sub_rules.get("direct", []):
        pass  # will batch below
    # Batch by type
    for sub in settings.get("subscriptions", []):
        if not sub.get("enabled"):
            continue
        t = sub.get("type", "direct")
        if t not in ("direct", "vpn", "block"):
            continue
        outbound = "direct" if t == "direct" else ("block" if t == "block" else final)
        result.extend(_ft.subscription_rules_to_xray(sub["id"], t, outbound))
    return result

# ── Xray Config Builder ────────────────────────────────────────────────────────
def _get_active_vpn_outbound(settings: dict) -> tuple[list, bool, Optional[str]]:
    """Return (outbounds, has_proxy, proxy_server_ip) for active VPN server."""
    # Every tunnelled egress -- AdGuard's CLI, FPTN and the own cascade -- is a
    # plain SOCKS address (egresses.py). The isolated ones sit behind a bridge
    # that can only leave through its tunnel, so a dead tunnel means failed
    # connections rather than a silent direct leak. AdGuard's own traffic to its
    # servers is bypassed at L3 (agvpn uid rule in iptables.sh).
    #
    # A key-based egress is the exception: xray is its client, so the key's
    # own outbound carries the house directly rather than through the key's
    # loopback SOCKS inbound (which exists for probes and pinned rules).
    ident = _eg.active(settings)
    if not ident:
        return [], False, None
    if _eg.is_key(ident):
        try:
            ob, info = parse_key(_eg.key_server(settings, ident)["key"])
            return [ob], True, info.get("server")
        except Exception:
            # Keys are checked when added; should one still not parse, the
            # house fails closed on its dead loopback port, never direct.
            pass
    return [_eg.outbound(settings, ident)], True, None


def _key_extras(settings: dict) -> tuple[list, list, list]:
    """
    Inbounds, outbounds and rules that make each key-based server an egress
    like any other: a SOCKS port on loopback that leads to that key alone.
    Probes, the watchdog and pinned rules then reach a key the way they reach
    AdGuard or the cascade. Every key gets one, enabled or not, so a reserve
    can be measured before it is relied on.
    """
    inbounds, outbounds, rules = [], [], []
    for k in _eg.key_servers(settings):
        port = k.get("socks_port")
        if not port:
            continue
        try:
            ob, _ = parse_key(k.get("key", ""))
        except Exception:
            continue
        ident = _eg.KEY_PREFIX + k["id"]
        inbounds.append({"tag": "in-" + ident, "listen": _eg.KEY_HOST, "port": port,
                         "protocol": "socks", "settings": {"auth": "noauth", "udp": True}})
        outbounds.append(dict(ob, tag="egress-" + ident))
        rules.append({"type": "field", "inboundTag": ["in-" + ident], "outboundTag": "egress-" + ident})
    return inbounds, outbounds, rules

# ── Realtime conferencing ─────────────────────────────────────────────────────
# Video calls are the one kind of traffic a tunnel reliably makes worse. Measured
# on this gateway, same target, same probe, 300 samples: direct lost 0%, the
# tunnel lost 2-5% and added ~90 ms. Nothing is wrong with the tunnel -- that is
# simply what an extra continent costs, and conferencing is the workload with no
# retransmit to hide it behind. So these leave without it.
#
# Domains carry the signalling; media dials raw addresses with no name to sniff,
# which is why the address blocks matter more than the domain list here. The
# blocks are the large published ones the media actually lands on, not the full
# vendor list -- that changes too often to freeze into a package, and belongs in
# a "direct" source once imports exist.
REALTIME_DOMAINS = [
    "geosite:zoom",
    "domain:teams.microsoft.com", "domain:teams.live.com",
    "domain:teams.cloud.microsoft", "domain:skype.com", "domain:lync.com",
    "domain:sfbassets.com", "domain:trouter.io", "domain:trouter.communication.microsoft.com",
]
REALTIME_IPS = [
    # Zoom media
    "149.137.0.0/17", "170.114.0.0/16", "206.247.0.0/16", "144.195.0.0/16",
    "156.45.0.0/17", "166.108.64.0/18", "173.231.80.0/20", "147.124.96.0/19",
    "64.125.62.0/24", "64.211.144.0/20", "65.39.152.0/24", "69.174.108.0/22",
    "204.80.104.0/21", "209.9.211.0/24", "213.19.144.0/24", "221.122.88.0/21",
    # Teams / Skype media
    "52.112.0.0/14", "52.122.0.0/15", "13.107.64.0/18",
]

# The lists the two-sided profile is built from. `ru-blocked` is assembled from
# what does not work FROM Russia, whichever side does the blocking: the RKN
# registry and services that refuse Russian addresses both land in it. claude.ai
# and chatgpt.com are in it although nobody in Russia blocks them -- their
# owners do. That is the property that makes one list answer both halves of the
# question, and it is why this profile does not need a second list of "foreign
# companies that block us".
BLOCKED_LISTS = ["geosite:ru-blocked"]

# The same question asked of addresses, and the half that was missing. A
# domain list only decides traffic that carries a name: xray sniffs SNI, and a
# client that dials an address directly never sends one. Telegram is the whole
# argument -- MTProto connects to its data centres by IP, so every domain list
# in the world routes none of it, and the profile sent it straight out to be
# blocked. The household noticed within hours, which is the correct amount of
# time for a gateway to take to prove a design wrong.
#
# Measured before adding: 89 486 networks over both lists, 0.019% of IPv4. The
# largest entries are Meta's (157.240.0.0/16, 57.144.0.0/14), which is exactly
# right. This is not a quiet return to tunnelling everything.
BLOCKED_IP_LISTS = ["geoip:ru-blocked", "geoip:ru-blocked-community"]

# Google's shared front-end space. These ranges have carried every Google
# service for over a decade -- Search, Gmail, Drive, the clients6 RPC family and
# YouTube alike -- and Google moves services between the addresses inside them
# freely. So an address here says which company answers, never which service.
#
# This matters because `geoip:ru-blocked-community` lists 64.233.161.0/24 and
# 64.233.162.0/24 whole. Those two /24s serve `clients6.google.com`, the RPC
# host family behind Drive, Tasks, Keep and Gemini, none of which is blocked.
# The result was a service routed by the luck of the DNS round robin: the same
# name went through the tunnel or straight out depending on which of its dozen
# addresses came back. Nothing failed outright, which is what made it hard to
# see -- but a session that authenticates from one exit and calls its backend
# from another is exactly the condition that cost this household Gemini and the
# television's home screen.
GOOGLE_FRONTEND = (
    "64.233.160.0/19",  "66.102.0.0/20",   "66.249.64.0/19",  "72.14.192.0/18",
    "74.125.0.0/16",    "108.177.0.0/17",  "142.250.0.0/15",  "172.217.0.0/16",
    "172.253.0.0/16",   "173.194.0.0/16",  "209.85.128.0/17", "216.58.192.0/19",
    "216.239.32.0/19",
)

# Where a blocked-list entry inside that space stops being a target and starts
# being collateral. A /32 there is somebody naming one YouTube front end on
# purpose and is honoured; a /24 is 256 shared addresses swept up wholesale.
SHARED_EDGE_PREFIX = 28


# The mirror image: Russian services that refuse FOREIGN addresses -- ozon.ru,
# rzd.ru, pochta.ru and 164 more. Sending these through a US exit breaks them,
# which is what a hand-written force_ozon_direct setting used to paper over for
# exactly one of them. The list covers the class and is updated weekly with
# everything else.
RU_ONLY_LISTS = ["geosite:category-ru", "geosite:ru-available-only-inside"]

def shared_edge_collateral(blocked_nets, frontend=GOOGLE_FRONTEND,
                           coarser_than: int = SHARED_EDGE_PREFIX) -> list[str]:
    """
    Blocked-list entries that are too coarse to mean what they say.

    Returns the networks inside `frontend` that are coarser than
    `coarser_than`, so the profile can hand them back to the domain rules
    rather than tunnelling a whole shared edge on the strength of one entry.
    Computed from the list rather than hardcoded: the lists are refreshed
    weekly, and a fix that names today's two /24s would go stale by Thursday.
    """
    try:
        fe = [ipaddress.ip_network(n) for n in frontend]
    except ValueError:
        return []
    out: list[str] = []
    for raw in blocked_nets:
        try:
            net = raw if isinstance(raw, ipaddress._BaseNetwork) \
                else ipaddress.ip_network(raw)
        except (ValueError, TypeError):
            continue
        if net.prefixlen >= coarser_than:
            continue                       # surgical enough to be deliberate
        if any(net.subnet_of(f) for f in fe if f.version == net.version):
            out.append(str(net))
    return sorted(set(out))


_shared_edge_cache: tuple = (None, [])


def shared_edge_nets() -> list:
    """
    The collateral above, as networks, recomputed only when the lists change.

    Scanning ninety thousand entries against thirteen ranges is cheap once a
    week and far too expensive on every route test, which is a page the
    household refreshes by hand.
    """
    global _shared_edge_cache
    try:
        mtime = (CFG_DIR / "geoip.dat").stat().st_mtime
    except Exception:
        return []
    if _shared_edge_cache[0] == mtime:
        return _shared_edge_cache[1]
    nets: list = []
    for cat in ("RU-BLOCKED", "RU-BLOCKED-COMMUNITY"):
        try:
            nets += _load_geoip(cat)
        except Exception:
            pass
    found = [ipaddress.ip_network(n) for n in shared_edge_collateral(nets)]
    _shared_edge_cache = (mtime, found)
    return found


def _shared_edge_rules() -> list[dict]:
    """The collateral as one direct rule, or nothing when there is none."""
    found = shared_edge_nets()
    if not found:
        return []
    return [{"type": "field", "ip": [str(n) for n in found],
             "outboundTag": "direct"}]


def _realtime_rules(enabled: bool) -> list[dict]:
    """Send conferencing media straight out, ahead of the profile's catch-all."""
    if not enabled:
        return []
    return [
        {"type": "field", "domain": REALTIME_DOMAINS, "outboundTag": "direct"},
        {"type": "field", "ip":     REALTIME_IPS,     "outboundTag": "direct"},
    ]

def _discovered_domains(settings: dict) -> list[str]:
    """Names the probe measured as blocked and nobody switched off."""
    return _bp.routed_domains(settings.get("discovered", []))


def _discovered_addresses(settings: dict) -> list[str]:
    """
    Addresses likewise. Kept apart because xray routes them with a different
    field, and because most of what the traffic log holds IS an address: a
    client that dials one never sent a name for xray to record. Telegram is
    the case that made this necessary rather than tidy.
    """
    return _bp.routed_addresses([r for r in settings.get("discovered", [])
                                 if r.get("source") != "live"])


def _live_addresses(settings: dict) -> list[str]:
    """
    Addresses the freeze detector routed. Kept in a rule of their own, last
    before the catch-all, so they can be replaced in the running xray without a
    restart (see _hot_update_live). The position loses nothing: the detector
    only ever sees traffic that fell through to the catch-all -- anything an
    earlier rule already sent to the tunnel never froze on the direct path.
    """
    return _bp.routed_addresses([r for r in settings.get("discovered", [])
                                 if r.get("source") == "live"])


def _pinned_target(settings: dict, ident: str, final: str) -> dict:
    """
    Where a rule pinned to one egress sends its traffic.

    To a balancer over that egress alone, with the household's tunnel as its
    fallback: while xray's observatory sees the egress answer, the rule rides
    it; the moment it stops, the same traffic goes wherever everything else
    tunnelled goes, rather than nowhere. An egress that is switched off, or no
    tunnel at all, leaves the rule on the ordinary route.
    """
    if final != "proxy" or not _eg.enabled(settings, ident):
        return {"outboundTag": final}
    return {"balancerTag": "pin-" + ident}


# Google's own front ends (its services, not Google Cloud customers, which
# geoip:google also holds): where a browser's QUIC to Google lands.
GOOGLE_FRONTENDS = ["64.233.160.0/19", "66.102.0.0/20", "66.249.64.0/19", "72.14.192.0/18",
                    "74.125.0.0/16", "108.177.0.0/17", "142.250.0.0/15", "172.217.0.0/16",
                    "172.253.0.0/16", "173.194.0.0/16", "209.85.128.0/17", "216.58.192.0/19",
                    "216.239.32.0/19"]
_GOOGLE_DOMAINS = ("google.com", "googleapis.com", "gstatic.com", "youtube.com", "googlevideo.com",
                   "ytimg.com", "ggpht.com", "googleusercontent.com")


def _is_google(value: str) -> bool:
    return any(value == d or value.endswith("." + d) for d in _GOOGLE_DOMAINS)


def _quic_block(field: str, value: str, reason: str, ip_done: bool) -> list[dict]:
    """
    QUIC (UDP 443) for a site pinned to an egress that carries TCP only.

    WARP's proxy has no UDP, so QUIC sent to it dies -- and QUIC whose name
    xray cannot read (Chrome's post-quantum hello often spans two packets) is
    not pinned at all and leaves through the house's egress, where Google sees
    Russia (2026-10-20: 526 such connections against 1152 lost in WARP).
    Refused outright instead, browsers fall back to TCP at once, where the name
    is read reliably and the pin holds. For Google the refusal also covers its
    front-end addresses, for the hellos with no readable name.
    """
    out = [{"type": "field", "network": "udp", "port": "443", field: [value],
            "outboundTag": "block", "_reason": reason + ":quic"}]
    if field == "domain" and not ip_done and _is_google(value.split(":", 1)[-1]):
        out.append({"type": "field", "network": "udp", "port": "443", "ip": GOOGLE_FRONTENDS,
                    "outboundTag": "block", "_reason": reason + ":quic-google"})
    return out


def _pinned_extras(settings: dict, rules: list[dict]) -> tuple[list, list, Optional[dict]]:
    """Outbounds, balancers and the observatory the pinned rules need."""
    pinned = sorted({r["balancerTag"][4:] for r in rules if str(r.get("balancerTag", "")).startswith("pin-")})
    if not pinned:
        return [], [], None
    # A key's egress-<id> outbound is always there (_key_extras).
    outbounds = [dict(_eg.outbound(settings, e), tag="egress-" + e) for e in pinned if not _eg.is_key(e)]
    balancers = [{"tag": "pin-" + e, "selector": ["egress-" + e], "fallbackTag": "proxy",
                  "strategy": {"type": "random"}} for e in pinned]
    # Probed every 20 s through each pinned egress -- the same target the
    # watchdog and the probes use, so "alive" means one thing everywhere. The
    # interval is also how long a pinned rule rides the fallback after every
    # xray restart (an unprobed egress counts as dead) and how long it keeps
    # trying a dead one: at 1 m that measured 26 s to fall back and ~2 min to
    # return on the gateway, 20 s cuts both to under half a minute.
    observatory = {"subjectSelector": ["egress-" + e for e in pinned], "probeURL": "https://www.google.com/generate_204",
                   "probeInterval": "20s", "enableConcurrency": True}
    return outbounds, balancers, observatory


def _profile_rules(settings, ident, final):
    """Single ordered policy compiler, consumed by datapath and route preview."""
    config = _profiles.effective(settings, ident)
    rules = []
    def add(field, values, outbound, reason):
        if values:
            rules.append({"type": "field", field: values, "outboundTag": outbound, "_reason": reason})
    if ident == "direct":
        add("network", "tcp,udp", "direct", "catch-all")
        return rules
    # Exact availability constraint takes priority over any automatic tunnel rule.
    if ident in ("blocked_only", "all_except_ru") or settings.get("custom_profiles", {}).get(ident, {}).get("copied_from") in ("blocked_only", "all_except_ru"):
        add("domain", ["geosite:ru-available-only-inside"], "direct", "geosite:ru-available-only-inside")
    quic_ip_done = False
    for index, rule in enumerate(config["custom_rules"]):
        field = "ip" if rule["kind"] == "ip" else "domain"
        value = rule["value"] if field == "ip" else rule["kind"] + ":" + rule["value"]
        reason = "profile:custom:" + str(index + 1)
        if rule["route"].startswith("egress:"):
            target = _pinned_target(settings, rule["route"][7:], final)
            if "balancerTag" in target and _eg.catalog(settings).get(rule["route"][7:], {}).get("tcp_only"):
                rules.extend(_quic_block(field, value, reason, quic_ip_done))
                quic_ip_done = quic_ip_done or (field == "domain" and _is_google(rule["value"]))
            rules.append({"type": "field", field: [value], "_reason": reason, **target})
        else:
            add(field, [value], final if rule["route"] == "tunnel" else "direct", reason)
    if config["apple_vpn"]:
        add("domain", ["domain:cdn-apple.com", "domain:itunes.apple.com", "domain:aaplimg.com"], final, "apple-cdn-override")
    add("domain", ["full:" + d for d in config["extra_tunnel_domains"]], final, "profile:extra_tunnel_domains")
    for service in _profiles.SERVICES:
        if service["id"] in config["services"]:
            add("domain", service["domains"], final, "service:" + service["id"])
    if config["use_discovered"]:
        add("domain", ["domain:" + d for d in _discovered_domains(settings)], final, "probe:discovered")
    disabled_lists = set(config.get("disabled_tunnel_lists", []))
    enabled_lists = [v for v in config["tunnel_lists"] if v not in disabled_lists]
    add("domain", [v for v in enabled_lists if v.startswith("geosite:")], final, "geosite_database")
    if config["realtime_direct"]:
        rules.extend(dict(r, _reason="realtime") for r in _realtime_rules(True))
    if config["use_discovered"]:
        add("ip", _discovered_addresses(settings), final, "probe:discovered")
    family = settings.get("custom_profiles", {}).get(ident, {}).get("copied_from", ident)
    if family in ("blocked_only", "all_except_ru"):
        add("domain", ["geosite:category-ru"], "direct", "geosite:category-ru")
        add("ip", ["geoip:ru"], "direct", "geoip:ru")
    ip_lists = [v for v in enabled_lists if v.startswith("geoip:")]
    if ip_lists:
        rules.extend(dict(r, _reason="shared-edge") for r in _shared_edge_rules())
        add("ip", ip_lists, final, "geoip_database")
    rules.append({"type": "field", "network": "tcp", "port": "5228", "outboundTag": "direct", "_reason": "push-notifications"})
    if config["use_discovered"]:
        add("ip", _live_addresses(settings), final, "freeze:live")
    add("network", "tcp,udp", final if config["default_route"] == "tunnel" else "direct", "catch-all")
    return rules


def _compiled_rules(settings, final, proxy_server_ip=None):
    profile = settings.get("profile", "all_except_ru")
    custom = settings.get("custom_rules", {})
    if profile == "direct":
        final = "direct"
    rules = [*([{"type": "field", "ip": [proxy_server_ip], "outboundTag": "direct", "_reason": "vpn-server-ip"}] if proxy_server_ip else []),
             {"type": "field", "ip": ["geoip:private"], "outboundTag": "direct", "_reason": "geoip:private"},
             {"type": "field", "domain": ["geosite:private"], "outboundTag": "direct", "_reason": "geosite:private"}]
    if profile == "direct":
        return rules + _profile_rules(settings, profile, final)
    for name, tag in (("always_direct", "direct"), ("always_vpn", final)):
        rules.extend(dict(r, _reason="custom:" + name) for r in _rules_to_xray_entry(custom.get(name, []), tag))
    rules.extend(_build_device_rules(settings, final))
    rules.extend(_ft.build_group_policy_rules(settings, final))
    rules.extend(_build_subscription_rules(settings, final))
    rules.extend(_profile_rules(settings, profile, final))
    return _tag_tail(rules)


# The two rules the running xray can have replaced without a restart. Only the
# global ones are tagged: device and group policies reuse the profile compiler
# with a source condition, and a tag shared with them would make a removal by
# tag take their rules out too.
LIVE_TAG, CATCH_TAG = "freeze-live", "catch-all"
XRAY_API = "127.0.0.1:10085"


def _tag_tail(rules: list[dict]) -> list[dict]:
    if rules and rules[-1].get("_reason") == "catch-all" and "source" not in rules[-1]:
        rules[-1] = dict(rules[-1], ruleTag=CATCH_TAG)
        if len(rules) > 1 and rules[-2].get("_reason") == "freeze:live" and "source" not in rules[-2]:
            rules[-2] = dict(rules[-2], ruleTag=LIVE_TAG)
    return rules


def build_xray_config(settings: dict) -> dict:
    profile        = settings.get("profile", "all_except_ru")
    vpn_obs, has_proxy, proxy_server_ip = _get_active_vpn_outbound(settings)
    outbounds = vpn_obs + [
        {"protocol": "freedom", "tag": "direct",
         "streamSettings": {"sockopt": dict(_sockopt(), domainStrategy="UseIP")}},
        {"protocol": "blackhole", "tag": "block"},
    ]
    final = "proxy" if has_proxy else "direct"
    if profile == "direct":
        # Emergency profile: nothing goes through the tunnel. Overriding `final`
        # here (before the rules are built) makes every rule that would have
        # pointed at the proxy resolve to direct as well.
        final = "direct"

    rules = [{k: v for k, v in r.items() if not k.startswith("_")}
             for r in _compiled_rules(settings, final, proxy_server_ip)]
    pin_outbounds, balancers, observatory = _pinned_extras(settings, rules)
    key_inbounds, key_outbounds, key_rules = _key_extras(settings)
    outbounds = outbounds + key_outbounds + pin_outbounds
    rules = key_rules + rules

    return {
        "log": {"loglevel": "warning",
                "access": str(LOGS / "access.log"),
                "error":  str(LOGS / "xray.log")},
        "inbounds": [{
            "tag": "tproxy-in", "port": 12345,
            "protocol": "dokodemo-door",
            "settings": {"network": "tcp,udp", "followRedirect": True},
            # routeOnly: the sniffed name is used to choose a route and then
            # discarded. That is why nothing in access.log has ever carried a
            # name, and why every page built on that log shows 157.240.205.60
            # where it means instagram.
            #
            # The obvious fix does not work, and this comment exists so nobody
            # spends the afternoon again: setting routeOnly false was tried on
            # the live gateway against Xray 26.3.27 and NOT ONE name appeared
            # in the log. For a dokodemo-door TPROXY inbound the access line is
            # written from the original destination whatever sniffing later
            # decides. It was reverted rather than left, because with the
            # destination replaced by a name every direct connection pays for
            # the gateway's resolver to pick an address the client had already
            # chosen -- a real cost for no benefit at all.
            #
            # Sniffing itself is fine, measured the same afternoon:
            # www.linkedin.com and www.openai.com route to the tunnel although
            # neither address is on any address list, so the name is read and
            # used. Getting it INTO the log needs the names from somewhere
            # else -- the resolver this gateway already runs. See backlog 11.
            "sniffing": {"enabled": True,
                         "destOverride": ["http", "tls", "quic"],
                         "routeOnly": True},
            "streamSettings": {"sockopt": {"tproxy": "tproxy", "mark": 255}},
        }] + key_inbounds,
        "outbounds": outbounds,
        "routing": {"domainStrategy": "IPIfNonMatch", "rules": rules,
                    **({"balancers": balancers} if balancers else {})},
        **({"observatory": observatory} if observatory else {}),
        # Routing service only, on loopback: lets the freeze detector swap its
        # rule into the running xray instead of restarting it, which drops
        # every connection in the house. No stats service -- see below.
        "api": {"tag": "api", "listen": XRAY_API, "services": ["RoutingService"]},
        # stats/policy removed: per-connection goroutine counters leaked file descriptors,
        # causing "accept4: too many open files" after 3 days of operation (65535 FD exhaustion).
    }

# ── DNS Config ─────────────────────────────────────────────────────────────────
def _validate_dns_ip(ip: str) -> bool:
    """
    An upstream as dnsmasq spells it: an address, optionally with a port.

    The gateway's own upstream is 127.0.0.1#5053 -- the local DoH proxy, on a
    port because 53 belongs to dnsmasq itself. Validating with ip_address()
    alone rejected exactly the value the box was running on, so the DNS page
    refused to save the settings it was displaying.
    """
    addr, sep, port = ip.partition("#")
    if sep and not (port.isdigit() and 0 < int(port) < 65536):
        return False
    try: ipaddress.ip_address(addr); return True
    except ValueError: return False

def _validate_hostname(h: str) -> bool:
    return bool(re.match(r'^[a-zA-Z0-9.\-]+$', h) and len(h) <= 253)

def validate_dns_settings(dns: dict) -> list[str]:
    errors = []
    for ip in dns.get("upstream", []):
        if not _validate_dns_ip(ip):
            errors.append(f"Invalid upstream IP: {ip}")
    for ip in dns.get("upstream_ru", []):
        if not _validate_dns_ip(ip):
            errors.append(f"Invalid upstream_ru IP: {ip}")
    cs = dns.get("cache_size", 1000)
    if not isinstance(cs, int) or cs < 0 or cs > 100000:
        errors.append("cache_size must be 0–100000")
    for rec in dns.get("local_records", []):
        if not _validate_hostname(rec.get("hostname", "")):
            errors.append(f"Invalid hostname: {rec.get('hostname')}")
        if not _validate_dns_ip(rec.get("ip", "")):
            errors.append(f"Invalid IP for record: {rec.get('ip')}")
    return errors

# The web interface by name. A bare word in the address bar is a search in
# every browser, and the downstream router does not forward single-label names
# anyway (it answers NXDOMAIN itself; dotted ones it passes on) -- so the name
# people type is shunt.lan, and after the first visit the browser completes it
# from "shunt". The bare name is answered too, for clients that ask the
# gateway directly.
WEB_NAMES = ("shunt.lan", "shunt")

def web_name_lines(lan_ip: str, taken: list) -> list:
    """dnsmasq lines that point WEB_NAMES at the gateway, unless the user's
    own records already say where those names go."""
    if not lan_ip or lan_ip.startswith("127."):
        return []
    taken = {(t or "").lower().rstrip(".") for t in taken}
    names = [n for n in WEB_NAMES if n not in taken]
    if not names:
        return []
    return ["", "# The web interface: http://%s" % WEB_NAMES[0]] + \
           ["address=/%s/%s" % (n, lan_ip) for n in names]

def build_dnsmasq_conf(dns: dict, split: Optional[tuple[list, list]] = None) -> str:
    """
    The whole dnsmasq configuration, not only the DNS half.

    apply_topology.py writes this same file with the interface binding and the
    DHCP server the downstream router leases its WAN address from. This function
    used to emit neither, so saving DNS settings replaced that file with one
    that served no DHCP -- and the router silently stopped getting an address at
    its next renewal. Two writers, one file, incompatible content. Whichever
    runs last must produce something complete.
    """
    lan_ip = _get_lan_ip() or "127.0.0.1"
    lan_if = ""
    try:
        for line in (CFG_DIR / "network.conf").read_text().splitlines():
            if line.startswith("LAN_IF="):
                lan_if = line.split("=", 1)[1].strip()
    except Exception:
        pass
    lines = ["# Generated by shunt — do not edit manually"]
    if lan_if:
        lines.append(f"interface={lan_if}")
    else:
        lines.append(f"listen-address={lan_ip}")
    lines += [
        # bind-dynamic rather than bind-interfaces: the latter claims its
        # sockets once at start-up, so a gateway booted with the LAN cable out
        # never serves anything on that interface afterwards.
        "bind-dynamic",
        "port=5335",
        "no-resolv",
        # The gateway's own /etc/hosts is not the LAN's business: without this
        # every client asking for "node" was told 127.0.1.1 -- itself.
        "no-hosts",
        f"cache-size={dns.get('cache_size', 1000)}",
        "",
    ]
    for ip in dns.get("upstream", ["192.168.50.1"]):
        lines.append(f"server={ip}")
    for ip in dns.get("upstream_ru", []):
        lines.append(f"server=/ru/{ip}")
        lines.append(f"server=/local/{ip}")
    # Names the routing sends direct are resolved by the Russian upstreams too,
    # and names it tunnels under those zones go back abroad (dnssplit.py).
    if split and dns.get("upstream_ru"):
        direct, back = split
        lines += ["", "# DNS follows the route: direct names, Russian resolvers (%d zones; "
                  "%d tunnelled zones back to the default)" % (len(direct), len(back))]
        lines += _dsplit.dnsmasq_lines(direct, back, dns["upstream_ru"])
    for rec in dns.get("local_records", []):
        lines.append(f"address=/{rec['hostname']}/{rec['ip']}")
    lines += web_name_lines(lan_ip, [r.get("hostname", "") for r in dns.get("local_records", [])])
    # The DHCP half belongs to the topology, but it lives in this file, so it
    # has to be reproduced here or writing DNS settings would delete it.
    if lan_if and lan_ip and lan_ip != "127.0.0.1":
        net = lan_ip.rsplit(".", 1)[0]
        lines += [
            "",
            "# DHCP for the downstream router's WAN port",
            "dhcp-authoritative",
            f"dhcp-range={net}.10,{net}.50,255.255.255.0,12h",
            f"dhcp-option=3,{lan_ip}",
            f"dhcp-option=6,{lan_ip}",
        ]
    return "\n".join(lines) + "\n"

def _dns_split(settings: dict) -> Optional[tuple[list, list]]:
    """
    (direct zones, tunnelled zones under them) from the rules the datapath
    runs, for the house's own profile -- not the emergency direct one, which
    would hand every name to the Russian resolvers for the length of an outage.
    None when it cannot be worked out; the configuration then keeps .ru alone,
    as before 2.31.
    """
    dns = settings.get("dns") or {}
    if not dns.get("upstream_ru"):
        return None
    try:
        profile = settings.get("fallback_saved_profile") or settings.get("profile", "all_except_ru")
        if profile == "direct":
            return None
        rules = _compiled_rules(dict(settings, profile=profile), "proxy")
        # Working it out reads the lists and walks ~20 thousand names (~20 s on
        # the gateway); most applies change no name-based rule, so the answer
        # is kept for as long as those rules and the list file stay the same.
        try:
            st = GEOSITE_DAT.stat()
            stamp = [st.st_mtime_ns, st.st_size]
        except OSError:
            stamp = None
        key = json.dumps([[r for r in rules if "domain" in r or r.get("_reason") == "catch-all"], stamp],
                         sort_keys=True, default=str)
        if _dns_split_memo.get("key") == key:
            return _dns_split_memo["value"]
        names = {n for kind, n in _geo.referenced({"routing": {"rules": rules}}) if kind == "geosite"}
        names = {n.split("@")[0] for n in names}
        value = _dsplit.split(rules, _geo.entries(GEOSITE_DAT, names))
        _dns_split_memo.update(key=key, value=value)
        return value
    except Exception:
        return None


_dns_split_memo: dict = {}


def build_dnsmasq_conf_full(settings: dict) -> str:
    """Build full dnsmasq config including adblock rules."""
    base = build_dnsmasq_conf(settings.get("dns", DEFAULT_SETTINGS["dns"]), _dns_split(settings))
    adblock_lines = _ft.build_adblock_dnsmasq_lines(settings)
    if adblock_lines:
        base += "\n# Adblock rules\n" + "\n".join(adblock_lines) + "\n"
    return base

def apply_dns_config(dns: dict, settings: Optional[dict] = None) -> tuple[bool, str]:
    """Write dnsmasq config (with optional adblock) and restart. Returns (ok, error)."""
    try:
        if settings is not None:
            conf = build_dnsmasq_conf_full(settings)
        else:
            conf = build_dnsmasq_conf(dns)
        DNS_CONF.write_text(conf)
        _direct_dns_rules(dns)
        r = subprocess.run(["systemctl", "restart", "dnsmasq"],
                           capture_output=True, text=True, timeout=10)
        if r.returncode != 0:
            return False, r.stderr[:200]
        return True, ""
    except Exception as e:
        return False, str(e)


def _direct_dns_rules(dns: dict) -> None:
    """
    The resolvers for direct names reached directly, as iptables.sh does at
    start (direct_dns): a resolver added here would otherwise be asked
    through the tunnel until the next restart of the datapath.
    """
    try:
        have = subprocess.run(["ip", "rule", "show", "priority", "50"],
                              capture_output=True, text=True, timeout=5).stdout
    except (OSError, subprocess.SubprocessError):
        return
    for ip in dns.get("upstream_ru", []):
        ip = str(ip).split("#", 1)[0]          # dnsmasq's address#port
        try:
            ipaddress.IPv4Address(ip)
        except ValueError:
            continue
        if re.search(r"\bto %s\b" % re.escape(ip), have):
            continue
        subprocess.run(["ip", "rule", "add", "to", ip + "/32", "priority", "50", "lookup", "main"],
                       capture_output=True, timeout=5)

_dns_sync_lock = threading.Lock()


def _sync_dns(settings: dict) -> str:
    """
    Bring dnsmasq in line with the rules just applied. Restarted only when the
    file actually changes: a restart empties the cache, and most rule edits do
    not move a single name between resolvers.
    """
    with _dns_sync_lock:
        try:
            conf = build_dnsmasq_conf_full(settings)
            if DNS_CONF.exists() and DNS_CONF.read_text() == conf:
                return "unchanged"
            DNS_CONF.write_text(conf)
            r = subprocess.run(["systemctl", "restart", "dnsmasq"], capture_output=True, text=True, timeout=15)
            return "restarted" if r.returncode == 0 else "restart failed: " + r.stderr[:120]
        except Exception as e:
            return "failed: %s" % e


def get_dns_status() -> dict:
    """
    dnsmasq's state, and whether each upstream actually answers.

    This used to call connect() on a UDP socket, which touches no network and
    cannot fail: it reported 192.0.2.1 as reachable in 0 ms and the gateway's
    real resolver as unreachable, because `127.0.0.1#5053` made the address
    parser throw. Now every upstream is asked a question.
    """
    try:
        dns_active = subprocess.run(["systemctl", "is-active", "dnsmasq"],
                                    capture_output=True, text=True).stdout.strip()
        s = load_settings()
        ups = list(s.get("dns", {}).get("upstream", []))
        with ThreadPoolExecutor(max_workers=8) as pool:
            probed = list(pool.map(lambda u: _dns.probe(u, timeout=2.0), ups))
        return {"dnsmasq": dns_active,
                "upstreams": [{"ip": r["server"],
                               "reachable": bool(r.get("answering")),
                               "latency_ms": r.get("latency_ms"),
                               "error": r.get("error")} for r in probed]}
    except Exception as e:
        return {"dnsmasq": "unknown", "upstreams": [], "error": str(e)}

# ── Snapshot Management ────────────────────────────────────────────────────────
def _snap_path(snap_id: str) -> Path:
    return SNAP_DIR / f"snap_{snap_id}.json"

def create_snapshot(reason: str, settings: Optional[dict] = None) -> str:
    SNAP_DIR.mkdir(parents=True, exist_ok=True)
    snap_id = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    s = settings or load_settings()
    xray_cfg = {}
    if XCFG.exists():
        try:  xray_cfg = json.loads(XCFG.read_text())
        except Exception: pass
    snap = {"id": snap_id, "timestamp": datetime.now(timezone.utc).isoformat(),
            "reason": reason, "settings": s, "xray_config": xray_cfg}
    _snap_path(snap_id).write_text(json.dumps(snap, indent=2))
    _rotate_snapshots(); return snap_id

def _rotate_snapshots() -> None:
    snaps = sorted(SNAP_DIR.glob("snap_*.json"), key=lambda p: p.name)
    for old in snaps[:-MAX_SNAPSHOTS]:
        try: old.unlink()
        except Exception: pass

def list_snapshots() -> list[dict]:
    SNAP_DIR.mkdir(parents=True, exist_ok=True)
    result = []
    for p in sorted(SNAP_DIR.glob("snap_*.json"), key=lambda x: x.name, reverse=True):
        try:
            snap = json.loads(p.read_text())
            result.append({"id": snap["id"], "timestamp": snap["timestamp"],
                           "reason": snap.get("reason", ""),
                           "profile": snap.get("settings", {}).get("profile", "?"),
                           "has_vpn": bool(snap.get("settings", {}).get("vpn_key") or
                                          snap.get("settings", {}).get("vpn_servers"))})
        except Exception:
            pass
    return result

def restore_snapshot(snap_id: str) -> tuple[bool, str]:
    p = _snap_path(snap_id)
    if not p.exists(): return False, f"Snapshot {snap_id} not found"
    try:
        snap = json.loads(p.read_text())
    except Exception as e:
        return False, f"Failed to read snapshot: {e}"
    settings = snap.get("settings", {})
    xray_cfg = snap.get("xray_config", {})
    save_settings(settings)
    if xray_cfg: XCFG.write_text(json.dumps(xray_cfg, indent=2))
    r = subprocess.run(["systemctl", "restart", "shunt"], capture_output=True, text=True)
    if r.returncode != 0: return False, f"xray restart failed: {r.stderr[:200]}"
    fire_alert("config_rollback", f"Restored snapshot {snap_id}")
    return True, f"Restored snapshot {snap_id}"

# ── Apply Config (safe, with auto-rollback) ────────────────────────────────────
def apply_config(settings: dict, reason: str = "config_change",
                 _pre_settings: Optional[dict] = None) -> tuple[bool, str]:
    cfg = build_xray_config(settings)
    # Asked of the file before anything is written. A list renamed upstream --
    # category-ru-blocked became ru-blocked, delivered by a weekly timer that
    # nobody watches -- makes xray refuse the WHOLE configuration, not just the
    # rule naming it. Without this the failure arrives as "xray failed to
    # start", a rollback, and no hint that a geo list is the reason.
    gone = _geo.missing(cfg, GEOSITE_DAT, GEOIP_DAT)
    if gone:
        return False, ("В гео-базе нет списков: %s. Конфигурация не изменена. "
                       "Обновите базы (Обновить гео) или выберите другой профиль."
                       % ", ".join(gone))

    snap_id = create_snapshot(f"pre_{reason}", settings=_pre_settings)
    CFG_DIR.mkdir(parents=True, exist_ok=True)
    XCFG.write_text(json.dumps(cfg, indent=2))
    # settings.json is the single source of truth for what is open. Rewriting
    # the datapath's copy on every apply means a restored snapshot or a hand-
    # edited file cannot leave the wire disagreeing with the page.
    try:
        (CFG_DIR / "inbound.conf").write_text(
            _in.render_conf(settings.get("inbound", [])))
    except OSError:
        pass
    subprocess.run(["systemctl", "restart", "shunt"], capture_output=True)
    for _ in range(10):
        time.sleep(0.5)
        r = subprocess.run(["systemctl", "is-active", "shunt"],
                            capture_output=True, text=True)
        if r.stdout.strip() == "active":
            # Off the request path: reading the lists takes a few seconds.
            threading.Thread(target=_sync_dns, args=(copy.deepcopy(settings),), daemon=True).start()
            return True, ""
    # Auto-rollback
    ok, msg = restore_snapshot(snap_id)
    rolled = (f"xray failed to start; auto-rollback to {snap_id} "
              f"{'ok' if ok else 'FAILED: '+msg}")
    fire_alert("config_rollback", rolled)
    return False, rolled

# ── SOCKS proxy (sing-box inbound) ─────────────────────────────────────────────
def _read_singbox() -> dict:
    return json.loads(SINGBOX_CFG.read_text())

def port_is_listening(port: int) -> bool:
    """Something is accepting connections on this port, right now."""
    try:
        out = subprocess.run(["ss", "-tlnH", "sport", "=", ":%d" % port],
                             capture_output=True, text=True, timeout=5).stdout
        return bool(out.strip())
    except (OSError, subprocess.SubprocessError):
        return False

def _proxy_state() -> dict:
    """
    What the SOCKS inbound is configured to be, and whether it is actually up.

    The config file is the source of truth for the SETTINGS -- port, auth, which
    address it binds. It is not evidence that anything is listening: if sing-box
    refused the config the page would still report the proxy enabled. Those are
    two different facts and they are now two different fields.
    """
    st = {"enabled": False, "port": 1080, "listen": "0.0.0.0",
          "auth_enabled": False, "username": "", "restrict_to_home": False,
          "listening": False}
    try:
        cfg = _read_singbox()
    except Exception:
        return st
    for inb in cfg.get("inbounds", []):
        if inb.get("tag") == PROXY_TAG or inb.get("type") == "socks":
            users  = inb.get("users") or []
            listen = inb.get("listen", "0.0.0.0")
            st.update({"enabled": True, "port": inb.get("listen_port", 1080),
                       "listen": listen, "auth_enabled": bool(users),
                       "username": (users[0].get("username", "") if users else ""),
                       "restrict_to_home": listen not in ("0.0.0.0", "::", "")})
            st["listening"] = port_is_listening(st["port"])
            break
    return st

def apply_proxy(enabled: bool, port: int, restrict_to_home: bool,
                auth_enabled: bool, username: str, password: str) -> tuple[bool, str]:
    """Add/remove/modify the managed SOCKS inbound and restart sing-box.
    Validates with `sing-box check` first; rolls back if the service fails to come up."""
    try:
        cfg = _read_singbox()
    except Exception as e:
        return False, f"конфиг sing-box не читается: {e}"
    port = int(port)
    if not (1 <= port <= 65535):
        return False, "порт вне диапазона 1-65535"
    cfg["inbounds"] = [i for i in cfg.get("inbounds", [])
                       if i.get("tag") != PROXY_TAG and i.get("type") != "socks"]
    if enabled:
        listen = (_get_mgmt_ip() or "0.0.0.0") if restrict_to_home else "0.0.0.0"
        inb = {"type": "socks", "tag": PROXY_TAG, "listen": listen, "listen_port": port}
        if auth_enabled and username and password:
            inb["users"] = [{"username": username, "password": password}]
        cfg["inbounds"].append(inb)
    new_json = json.dumps(cfg, ensure_ascii=False, indent=2)
    Path("/tmp/singbox_check.json").write_text(new_json)
    chk = subprocess.run([SINGBOX_BIN, "check", "-c", "/tmp/singbox_check.json"],
                         capture_output=True, text=True)
    if chk.returncode != 0:
        return False, "конфиг невалиден: " + (chk.stderr or chk.stdout)[:200]
    backup = SINGBOX_CFG.read_text()
    SINGBOX_CFG.write_text(new_json)
    subprocess.run(["systemctl", "restart", "sing-box"], capture_output=True)
    for _ in range(16):
        time.sleep(0.5)
        r = subprocess.run(["systemctl", "is-active", "sing-box"], capture_output=True, text=True)
        if r.stdout.strip() == "active":
            return True, ""
    SINGBOX_CFG.write_text(backup)
    subprocess.run(["systemctl", "restart", "sing-box"], capture_output=True)
    return False, "sing-box не поднялся; выполнен откат к прежнему конфигу"

# ── Alerts ─────────────────────────────────────────────────────────────────────
def fire_alert(event: str, detail: str = "") -> None:
    """Non-blocking: record event, send webhook if configured and not on cooldown."""
    s = load_settings()
    cfg = s.get("alerts", {})
    now = time.time()
    # Log the event regardless of alert config
    entry = {"ts": datetime.now(timezone.utc).isoformat(), "event": event, "detail": detail}
    _alert_log.append(entry)
    if len(_alert_log) > ALERT_LOG_SIZE: _alert_log.pop(0)

    if not cfg.get("enabled"): return
    if event not in cfg.get("events", []): return
    cooldown = cfg.get("cooldown_min", 30) * 60
    last = _alert_last_sent.get(event, 0)
    if now - last < cooldown: return
    url = cfg.get("webhook_url", "").strip()
    if not url: return
    _alert_last_sent[event] = now
    # Fire-and-forget in background thread to not block caller
    import threading
    def _send():
        try:
            payload = json.dumps({
                "event": event, "detail": detail,
                "timestamp": entry["ts"],
                "gateway": "shunt",
            }).encode()
            req = urllib.request.Request(
                url, data=payload, method="POST",
                headers={"Content-Type": "application/json",
                         "User-Agent": "shunt-alert/1.5.0"})
            with urllib.request.urlopen(req, timeout=10): pass
        except Exception as exc:
            _alert_log.append({
                "ts": datetime.now(timezone.utc).isoformat(),
                "event": "_alert_send_error",
                "detail": f"{event}: {exc}",
            })
    threading.Thread(target=_send, daemon=True).start()

# ── Disk Health Check ──────────────────────────────────────────────────────────
async def _disk_monitor_loop() -> None:
    """Alert when root disk > 90% full."""
    await _idle(60)
    while True:
        try:
            du = shutil.disk_usage("/")
            pct = du.used / max(du.total, 1) * 100
            if pct > 90:
                fire_alert("disk_high", f"Root partition {pct:.1f}% full")
        except Exception:
            pass
        await _idle(3600)  # check every hour

async def _xray_fd_watchdog() -> None:
    """Monitor shunt file descriptor usage and restart before exhaustion.

    Root cause of Jun-04 outage: xray exhausted its 65535 FD limit after 3 days
    of operation (high-traffic home gateway with long-lived TLS/QUIC sessions),
    causing accept4: too many open files. Systemd did NOT restart because the
    process was still 'active' — it just couldn't accept new connections.

    This watchdog restarts xray when FD usage exceeds 80% of limit.
    Also checks xray.log for the error signature as a fallback.
    """
    await _idle(120)  # let everything start first
    while True:
        try:
            # Method 1: count open FDs via /proc/<pid>/fd
            r = subprocess.run(
                ["systemctl", "show", "-p", "MainPID", "shunt"],
                capture_output=True, text=True)
            pid_str = r.stdout.strip().split("=")[-1].strip()
            if pid_str and pid_str != "0":
                fd_dir = Path(f"/proc/{pid_str}/fd")
                if fd_dir.exists():
                    fd_count = len(list(fd_dir.iterdir()))
                    # Limit is 1048576 (after fix); warn at 80% = ~838K
                    # For safety also alert if we somehow hit old 65535 threshold
                    fd_warn = 800_000
                    if fd_count > fd_warn:
                        _restart_xray_watchdog(f"FD count {fd_count} > {fd_warn}")
                    elif fd_count > 50_000:
                        # Approaching old limit — log but don't restart yet
                        _log_watchdog(f"xray FD count elevated: {fd_count}")

            # Method 2: check xray.log for recent FD errors (fallback)
            xray_log = LOGS / "xray.log"
            if xray_log.exists():
                r2 = subprocess.run(
                    ["tail", "-20", str(xray_log)],
                    capture_output=True, text=True)
                recent = r2.stdout
                if "too many open files" in recent:
                    _restart_xray_watchdog("xray.log: too many open files detected")

        except Exception:
            pass
        await _idle(300)  # check every 5 minutes

def _restart_xray_watchdog(reason: str) -> None:
    """Restart shunt due to watchdog detection."""
    fire_alert("vpn_down", f"Watchdog restart: {reason}")
    try:
        subprocess.run(["systemctl", "restart", "shunt"], capture_output=True)
    except Exception:
        pass

def _log_watchdog(msg: str) -> None:
    _alert_log.append({"ts": datetime.now(timezone.utc).isoformat(),
                        "event": "watchdog_info", "detail": msg})
    if len(_alert_log) > ALERT_LOG_SIZE:
        _alert_log.pop(0)

# ── GeoIP / GeoSite Parsers ────────────────────────────────────────────────────
def _varint(data: bytes, pos: int) -> tuple[int, int]:
    result = shift = 0
    while pos < len(data):
        b = data[pos]; pos += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80): return result, pos
        shift += 7
    return result, pos

def _parse_len_field(data: bytes, pos: int) -> tuple[bytes, int]:
    length, pos = _varint(data, pos)
    return data[pos:pos + length], pos + length

_geoip_ru_nets:    Optional[dict] = None   # category -> networks
_geoip_ru_mtime:   float          = 0.0
# The categories route_test has to be able to answer about. Loaded in ONE pass
# over the 70 MB file rather than one pass each, and only these: ru-blocked is
# 74 739 domains and holding every list in the file would be pointless.
_GEOSITE_WANTED = ("CATEGORY-RU", "RU-AVAILABLE-ONLY-INSIDE",
                   "RU-BLOCKED", "ANTIFILTER-DOWNLOAD-COMMUNITY")
_geosite_sets:     dict            = {}
_geosite_ru_mtime: float           = 0.0

_GEOIP_WANTED = ("RU", "RU-BLOCKED", "RU-BLOCKED-COMMUNITY")


def _load_geoip(cat: str = "RU") -> list:
    """
    One category of geoip.dat as networks. Was hardwired to RU, for the same
    reason the geosite loader was: the only question the tester could answer
    was "is this Russian". It now has to answer "is this a blocked address"
    too -- the half Telegram fell through, because MTProto dials data centres
    by IP and no domain list decides a packet that carries no name.
    """
    global _geoip_ru_nets, _geoip_ru_mtime
    geoip_path = CFG_DIR / "geoip.dat"
    try:   mtime = geoip_path.stat().st_mtime
    except Exception: return []
    cat = cat.upper()
    if _geoip_ru_nets is not None and mtime == _geoip_ru_mtime and cat in _geoip_ru_nets:
        return _geoip_ru_nets.get(cat, [])
    buckets: dict = {c: [] for c in (*_GEOIP_WANTED, cat)}
    try:
        data = geoip_path.read_bytes(); pos = 0; n = len(data)
        while pos < n:
            try:
                tag, pos = _varint(data, pos)
                wire = tag & 7; field = tag >> 3
                if wire == 2:
                    entry, pos = _parse_len_field(data, pos)
                    if field != 1: continue
                    cc = None; cidrs_raw = []
                    p = 0; m = len(entry)
                    while p < m:
                        t, p = _varint(entry, p); f, w = t >> 3, t & 7
                        if w == 2:
                            v, p = _parse_len_field(entry, p)
                            if f == 1: cc = v.decode("ascii", errors="replace").strip("\x00 ")
                            elif f == 2:
                                ip_b = plen = None; cp = 0; cm = len(v)
                                while cp < cm:
                                    ct, cp = _varint(v, cp); cf, cw = ct >> 3, ct & 7
                                    if cw == 2:
                                        iv, cp = _parse_len_field(v, cp)
                                        if cf == 1: ip_b = iv
                                    elif cw == 0:
                                        pval, cp = _varint(v, cp)
                                        if cf == 2: plen = pval
                                    else: break
                                if ip_b and plen is not None: cidrs_raw.append((ip_b, plen))
                        elif w == 0: _, p = _varint(entry, p)
                        elif w == 1: p += 8
                        elif w == 5: p += 4
                        else: break
                    key = (cc or "").upper()
                    if key in buckets:
                        networks = buckets[key]
                        for ip_b, plen in cidrs_raw:
                            try:
                                if len(ip_b) == 4:
                                    networks.append(ipaddress.IPv4Network((ip_b, plen), strict=False))
                                elif len(ip_b) == 16:
                                    networks.append(ipaddress.IPv6Network((ip_b, plen), strict=False))
                            except Exception: pass
                elif wire == 0: _, pos = _varint(data, pos)
                elif wire == 1: pos += 8
                elif wire == 5: pos += 4
                else: break
            except Exception: break
    except Exception: pass
    _geoip_ru_nets = buckets; _geoip_ru_mtime = mtime
    return buckets.get(cat, [])


def _ip_in_geoip_ru(addr: str) -> bool:
    return _ip_in_geoip(addr, ["geoip:ru"])


def _ip_in_geoip(addr: str, refs: list[str]) -> bool:
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False
    for ref in refs:
        cat = ref.split(":", 1)[1] if ":" in ref else ref
        if any(ip in net for net in _load_geoip(cat)):
            return True
    return False

def _empty_geosite() -> dict:
    return {"full": set(), "domain": set(), "plain": [], "regex": []}


def _load_geosite(cat: str) -> dict:
    """
    One category of geosite.dat, as matchable sets.

    Was hardwired to CATEGORY-RU, which was fine while the only question the
    route tester could answer was "is this Russian". It now has to answer "is
    this on a blocklist" as well, and parsing a 70 MB file once per category
    would be three passes for one answer -- so every category the tester needs
    is collected in a single walk and kept until the file changes.
    """
    global _geosite_sets, _geosite_ru_mtime
    cat = cat.upper()
    try:   mtime = GEOSITE_DAT.stat().st_mtime
    except Exception: return _empty_geosite()
    if _geosite_sets and mtime == _geosite_ru_mtime and cat in _geosite_sets:
        return _geosite_sets.get(cat, _empty_geosite())

    result: dict = {c: _empty_geosite() for c in (*_GEOSITE_WANTED, cat)}
    try:
        data = GEOSITE_DAT.read_bytes(); pos = 0; n = len(data)
        while pos < n:
            try:
                tag, pos = _varint(data, pos); wire = tag & 7; field = tag >> 3
                if wire == 2:
                    entry, pos = _parse_len_field(data, pos)
                    if field != 1: continue
                    cc = None; domains_raw = []
                    p = 0; m = len(entry)
                    while p < m:
                        t, p = _varint(entry, p); f, w = t >> 3, t & 7
                        if w == 2:
                            v, p = _parse_len_field(entry, p)
                            if f == 1: cc = v.decode("ascii", errors="replace").strip("\x00 ")
                            elif f == 2:
                                dtype = 0; dval = ""; dp = 0; dm = len(v)
                                while dp < dm:
                                    dt, dp = _varint(v, dp); df, dw = dt >> 3, dt & 7
                                    if dw == 0:
                                        dnum, dp = _varint(v, dp)
                                        if df == 1: dtype = dnum
                                    elif dw == 2:
                                        dv, dp = _parse_len_field(v, dp)
                                        if df == 2: dval = dv.decode("utf-8", errors="replace")
                                    else: break
                                if dval: domains_raw.append((dtype, dval.lower()))
                        elif w == 0: _, p = _varint(entry, p)
                        elif w == 1: p += 8
                        elif w == 5: p += 4
                        else: break
                    key = (cc or "").upper()
                    if key in result:
                        bucket = result[key]
                        for dtype, dval in domains_raw:
                            if dtype == 3:   bucket["full"].add(dval)
                            elif dtype == 2: bucket["domain"].add(dval)
                            elif dtype == 0: bucket["plain"].append(dval)
                            elif dtype == 1:
                                try:   bucket["regex"].append(re.compile(dval))
                                except Exception: pass
                elif wire == 0: _, pos = _varint(data, pos)
                elif wire == 1: pos += 8
                elif wire == 5: pos += 4
                else: break
            except Exception: break
    except Exception: pass
    _geosite_sets = result; _geosite_ru_mtime = mtime
    return result.get(cat, _empty_geosite())


def _domain_in_geosite(query: str, cat: str) -> bool:
    q = query.lower().rstrip(".")
    gs = _load_geosite(cat)
    if q in gs["full"]: return True
    for d in gs["domain"]:
        if q == d or q.endswith("." + d): return True
    for k in gs["plain"]:
        if k in q: return True
    for r in gs["regex"]:
        if r.search(q): return True
    return False


def _domain_in_geosite_ru(query: str) -> bool:
    return _domain_in_geosite(query, "CATEGORY-RU")


def _domain_in_any_geosite(query: str, refs: list[str]) -> Optional[str]:
    """The first of these geosite: references that matches, or None."""
    for ref in refs:
        cat = ref.split(":", 1)[1] if ":" in ref else ref
        if _domain_in_geosite(query, cat):
            return ref
    return None


# ── Route Tester ──────────────────────────────────────────────────────────────
_PRIVATE_NETS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
]
_PRIVATE_DOMAINS   = {"localhost", "local"}
_APPLE_CDN_DOMAINS = {"cdn-apple.com", "itunes.apple.com", "aaplimg.com"}

def _is_private_ip(addr: str) -> bool:
    try:
        ip = ipaddress.ip_address(addr)
        return any(ip in net for net in _PRIVATE_NETS)
    except ValueError: return False

def _is_private_domain(domain: str) -> bool:
    d = domain.lower().rstrip(".")
    return d in _PRIVATE_DOMAINS or d.endswith(".local") or d.endswith(".localhost")

def _domain_matches_apple_cdn(domain: str) -> bool:
    d = domain.lower().rstrip(".")
    return any(d == cdn or d.endswith("." + cdn) for cdn in _APPLE_CDN_DOMAINS)

def _custom_matches(rule: str, target_domain: Optional[str], target_ip: Optional[str]) -> bool:
    rule = rule.strip()
    if rule.startswith("domain:"):
        if not target_domain: return False
        d = rule[7:].lower(); q = target_domain.lower()
        return q == d or q.endswith("." + d)
    if rule.startswith("full:"):
        return bool(target_domain) and target_domain.lower() == rule[5:].lower()
    if rule.startswith("keyword:"):
        return bool(target_domain) and rule[8:].lower() in target_domain.lower()
    if rule.startswith("regexp:"):
        target = target_domain or target_ip or ""
        try: return bool(re.search(rule[7:], target))
        except Exception: return False
    if target_ip:
        try:
            net = ipaddress.ip_network(rule, strict=False)
            return ipaddress.ip_address(target_ip) in net
        except ValueError: pass
    if target_domain:
        d = rule.lower(); q = target_domain.lower()
        return q == d or q.endswith("." + d)
    return False

def _matches_realtime(domain: Optional[str], ips: list[str]) -> Optional[str]:
    """
    Whether conferencing routing claims this target, and which half claimed it.

    Built from the same two constants that generate the rules, so the answer the
    interface gives cannot drift from the rules xray is running -- which it did
    the moment those rules were added and this function did not exist: the page
    said Zoom went through the tunnel while the packets went straight out.

    `geosite:zoom` is not evaluated here; its addresses are, and Zoom media lands
    inside the published blocks either way, so the answer comes out the same
    without this file needing to read a geo database.
    """
    if domain:
        d = domain.lower().rstrip(".")
        for entry in REALTIME_DOMAINS:
            if not entry.startswith("domain:"):
                continue
            name = entry[7:].lower()
            if d == name or d.endswith("." + name):
                return entry
    for ip in ips:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            continue
        for cidr in REALTIME_IPS:
            try:
                if addr in ipaddress.ip_network(cidr):
                    return cidr
            except ValueError:
                continue
    return None

def route_test(target: str, settings: dict, profile_id: Optional[str] = None, source_ip: Optional[str] = None) -> dict:
    if profile_id is not None:
        settings = dict(settings, profile=profile_id)
    _profiles.effective(settings)
    target = target.strip()
    profile       = settings.get("profile", "all_except_ru")
    custom        = settings.get("custom_rules", {"always_direct": [], "always_vpn": []})
    _, has_vpn, _ = _get_active_vpn_outbound(settings)
    force_aaplimg = settings.get("force_aaplimg_vpn", True)
    final = "proxy" if has_vpn else "direct"
    # build_xray_config forces this for the emergency profile; without the same
    # line here the tester answers "proxy" for a gateway that is sending
    # everything straight out.
    if profile == "direct":
        final = "direct"

    domain: Optional[str] = None
    ips:    list[str]      = []
    target_type = "unknown"

    try:
        ipaddress.ip_network(target, strict=False)
        target_type = "cidr" if "/" in target else "ip"
        test_ip = str(ipaddress.ip_network(target, strict=False).network_address)
        ips = [test_ip]
    except ValueError:
        target_type = "domain"
        domain = target.lower().rstrip(".")
        if not re.match(r'^[a-zA-Z0-9.\-]+$', domain):
            return {"error": f"Invalid domain or IP: '{target}'", "outbound": None, "matched_rule": None}
        try:
            info = socket.getaddrinfo(domain, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
            ips = list({r[4][0] for r in info})[:5]
        except socket.gaierror:
            ips = []

    def result(outbound: str, rule: str, note: str = "", rule_source: str = "") -> dict:
        return {"target": target, "target_type": target_type, "domain": domain,
                "resolved_ips": ips, "outbound": outbound,
                "matched_rule": rule, "note": note or rule,
                "rule_source": rule_source, "error": None}

    vpn_server = None
    _, _, vpn_server = _get_active_vpn_outbound(settings)

    if vpn_server and ips and vpn_server in ips:
        return result("direct", "vpn-server-ip", f"VPN server {vpn_server} always direct", "system")
    for ip in ips:
        if _is_private_ip(ip):
            return result("direct", "geoip:private", f"{ip} is private range", "system")
    if domain and _is_private_domain(domain):
        return result("direct", "geosite:private", f"{domain} is private domain", "system")

    # A switched-off rule does not route anything, but it is exactly what
    # someone testing a domain wants to hear about: the whole point of the
    # switch is to turn a rule off and find out whether anything needed it.
    # Saying nothing would make the page look like the rule had been deleted.
    disabled_hit = ""
    for lst, tag in (("always_direct", "direct"), ("always_vpn", final)):
        for item in _norm_rules(custom.get(lst, [])):
            if not _custom_matches(item["rule"], domain, ips[0] if ips else None):
                continue
            if item["enabled"]:
                continue
            disabled_hit = disabled_hit or ("подошло бы выключенное правило "
                                            f"{lst}: {item['rule']}")

    for rule in _compiled_rules(settings, final, vpn_server):
        if "source" in rule and (not source_ip or not any(_custom_matches(n, None, source_ip) for n in rule["source"])):
            continue
        if "port" in rule:
            continue  # preview has no destination port
        hit = None
        for ref in rule.get("domain", []):
            if not domain:
                continue
            if ref == "geosite:private":
                match = _is_private_domain(domain)
            elif ref.startswith("geosite:"):
                match = _domain_in_any_geosite(domain, [ref])
            else:
                match = _custom_matches(ref, domain, None)
            if match:
                hit = ref
                break
        for ref in rule.get("ip", []):
            for ip in ips:
                match = (_is_private_ip(ip) if ref == "geoip:private" else _ip_in_geoip_ru(ip) if ref == "geoip:ru" else _ip_in_geoip(ip, [ref]) if ref.startswith("geoip:") else _custom_matches(ref, None, ip))
                if match:
                    hit = ref
                    break
            if hit:
                break
        if not hit and ("domain" in rule or "ip" in rule):
            continue
        reason = rule.get("_reason", "subscription")
        if reason in ("geosite_database", "geoip_database"):
            reason = hit
        source = "custom_rule" if reason.startswith(("custom:", "profile:custom:")) else "block_probe" if reason == "probe:discovered" else "geosite_database" if reason.startswith("geosite:") else "geoip_database" if reason.startswith("geoip:") or reason == "shared-edge" else "global_profile_fallback"
        pinned = str(rule.get("balancerTag", ""))[4:]
        note = ("Через выход «%s»; если он не отвечает — через активный выход"
                % _eg.label(settings, pinned)) if pinned in _eg.catalog(settings) else \
               "В списке заблокированных адресов" if reason == "geoip:ru-blocked" else ""
        r = result(rule.get("outboundTag") or final, reason, note, rule_source=source)
        if pinned:
            r["egress"] = pinned
        if disabled_hit:
            r["note"] += " — " + disabled_hit
        if rule.get("source"):
            r["rule_source"] = "device_or_group_policy"
        return r
    return result(final, "catch-all")

# ── Connection Explain ─────────────────────────────────────────────────────────
_explain_cache: dict[str, dict] = {}  # key → result

def explain_connection(src_ip: str, dst: str, dst_port: int,
                       proto: str, outbound: str, settings: dict) -> dict:
    cache_key = f"{src_ip}|{dst}|{dst_port}|{proto}"
    if cache_key in _explain_cache:
        return _explain_cache[cache_key]

    # Identify source device
    s_devices = settings.get("devices", {})
    src_mac = arp_ip_to_mac().get(src_ip, "")
    src_key = src_mac if src_mac else f"ip:{src_ip}"
    src_device = s_devices.get(src_key, {})
    src_name = src_device.get("name", "")
    device_policy = src_device.get("policy", "inherit")

    # Determine rule source
    rule_source = "global_profile_fallback"
    matched_rule = outbound
    note = ""

    if outbound in ("proxy", "direct"):
        result = route_test(dst, settings, source_ip=src_ip)
        rule_source = result.get("rule_source", "")
        matched_rule = result.get("matched_rule", outbound)
        note = result.get("note", "")

    # ASN / country (lightweight: just geoip:ru check)
    country = ""
    try:
        ipaddress.ip_address(dst)
        if _ip_in_geoip_ru(dst): country = "RU"
    except ValueError: pass

    out = {
        "src_ip":       src_ip,
        "src_mac":      src_mac,
        "src_name":     src_name,
        "device_policy": device_policy,
        "dst":          dst,
        "dst_port":     dst_port,
        "proto":        proto,
        "outbound":     outbound,
        "matched_rule": matched_rule,
        "rule_source":  rule_source,
        "note":         note,
        "country":      country,
    }
    _explain_cache[cache_key] = out
    if len(_explain_cache) > 500: # trim oldest
        oldest = next(iter(_explain_cache))
        del _explain_cache[oldest]
    return out

# ── Network helpers ────────────────────────────────────────────────────────────
def _get_lan_if() -> str:
    try:
        conf = (CFG_DIR / "network.conf").read_text()
        for line in conf.splitlines():
            if line.startswith("LAN_IF="):
                iface = line.split("=", 1)[1].strip()
                if iface: return iface
    except Exception: pass
    return "enp1s0"

def _usb_product_max_speed(device_link: Path) -> Optional[int]:
    """Walk up from a netdev's device symlink to the USB device node and parse
    its product string for the top speed, e.g. 'USB 10/100/1G/2.5G/5G LAN' → 5000.
    Returns Mbps, or None if no USB product string with a Gbit token is found."""
    try:
        node = device_link.resolve()
    except OSError:
        return None
    for _ in range(6):
        prod = node / "product"
        if prod.exists():
            try:
                text = prod.read_text()
            except OSError:
                return None
            # Gbit tokens like 1G / 2.5G / 5G / 10G are the meaningful ceiling;
            # the leading 10/100 are Mbit fallback modes we ignore.
            gtok = re.findall(r"(\d+(?:\.\d+)?)\s*G\b", text)
            if gtok:
                return int(max(float(t) for t in gtok) * 1000)
            return None
        node = node.parent
    return None

def list_net_interfaces() -> list[dict]:
    """Physical ethernet interfaces with link state, for the UI selector."""
    active = _get_lan_if()
    out: list[dict] = []
    for p in sorted(Path("/sys/class/net").iterdir()):
        name = p.name
        if name == "lo" or not (p / "device").exists():
            continue  # skip loopback, tun/bridges/virtual
        if (p / "wireless").exists():
            continue  # ethernet only — Wi-Fi can't serve as a TProxy LAN port
        try:
            if (p / "type").read_text().strip() != "1":  # ARPHRD_ETHER
                continue
            mac = (p / "address").read_text().strip()
            carrier = False
            try: carrier = (p / "carrier").read_text().strip() == "1"
            except OSError: pass
            speed = None
            try:
                sp = int((p / "speed").read_text().strip())
                if sp > 0: speed = sp
            except (OSError, ValueError): pass
            dev = (p / "device").resolve()
            bus = "usb" if "usb" in str(dev) else "pci"
            # Adapter capability (NOT the negotiated link). Two sources, because
            # neither is universal:
            #  1) ethtool "Supported link modes" — works for NICs on a dedicated
            #     driver (r8169 built-in, r8152 2.5G), but generic USB drivers
            #     like cdc_ncm report "Not reported" and yield nothing.
            #  2) USB product string, e.g. "USB 10/100/1G/2.5G/5G LAN" — the
            #     manufacturer's stated capability; reliable for the multigig
            #     USB adapters where ethtool comes up empty.
            max_speed = None
            try:
                et = subprocess.run(["ethtool", name], capture_output=True,
                                    text=True, timeout=5)
                modes = re.findall(r"(\d+)base", et.stdout.split("Advertised", 1)[0])
                if modes: max_speed = max(int(m) for m in modes)
            except Exception: pass
            if max_speed is None and bus == "usb":
                max_speed = _usb_product_max_speed(p / "device")
            driver = ""
            try: driver = (dev / "driver").resolve().name
            except OSError: pass
            ip = None
            r = subprocess.run(["ip", "-4", "addr", "show", name],
                               capture_output=True, text=True)
            m = re.search(r"inet (\d+\.\d+\.\d+\.\d+)", r.stdout)
            if m: ip = m.group(1)
            out.append({"name": name, "mac": mac, "link": carrier,
                        "speed_mbps": speed, "max_speed_mbps": max_speed,
                        "bus": bus, "driver": driver,
                        "ip": ip, "active": name == active})
        except OSError:
            continue
    return out

NETSWITCH_STATUS = CFG_DIR / "netswitch-status.json"
TOPOLOGY_STATUS  = CFG_DIR / "topology-status.json"
TOPOLOGY_TARGET  = CFG_DIR / "topology-target.json"

def _netswitch_running() -> bool:
    r = subprocess.run(["systemctl", "is-active", "xray-netswitch.service"],
                       capture_output=True, text=True)
    return r.stdout.strip() == "active"

def _topo_running() -> bool:
    r = subprocess.run(["systemctl", "is-active", "xray-topology.service"],
                       capture_output=True, text=True)
    return r.stdout.strip() == "active"

def _net_conf() -> dict:
    out = {}
    try:
        for line in (CFG_DIR / "network.conf").read_text().splitlines():
            if "=" in line and not line.lstrip().startswith("#"):
                k, v = line.split("=", 1); out[k.strip()] = v.strip()
    except Exception: pass
    return out

def _get_topology() -> str:
    return _net_conf().get("TOPOLOGY", "loop")

def _wan_status(wan_if: str) -> dict:
    """Link/IP/internet state of the WAN interface (inline monitoring)."""
    def _carrier(i):
        try: return (Path(f"/sys/class/net/{i}/carrier").read_text().strip() == "1")
        except OSError: return False
    ip = None
    r = subprocess.run(["ip", "-4", "addr", "show", wan_if], capture_output=True, text=True)
    m = re.search(r"inet (\d+\.\d+\.\d+\.\d+)", r.stdout)
    if m: ip = m.group(1)
    gw = None
    r = subprocess.run(["ip", "route", "show", "dev", wan_if], capture_output=True, text=True)
    m = re.search(r"default via (\d+\.\d+\.\d+\.\d+)", r.stdout)
    if m: gw = m.group(1)
    return {"iface": wan_if, "link": _carrier(wan_if), "ip": ip, "gateway": gw}

def _get_lan_ip() -> Optional[str]:
    try:
        r = subprocess.run(["ip", "-4", "addr", "show", _get_lan_if()],
                           capture_output=True, text=True)
        m = re.search(r"inet (\d+\.\d+\.\d+\.\d+)", r.stdout)
        return m.group(1) if m else None
    except Exception: return None

def _get_mgmt_ip():
    """Gateway's Home-LAN (192.168.50.0/24) address — how the UI is reached in inline (Wi-Fi mgmt)."""
    try:
        r = subprocess.run(["ip","-4","-o","addr","show"], capture_output=True, text=True)
        m = re.search(r"inet (192\.168\.50\.\d+)", r.stdout)
        return m.group(1) if m else None
    except Exception:
        return None

def _nav_flags(s: dict) -> dict:
    """Which side-menu sections are worth showing. Hides what is empty/disabled or
    meaningless in the current topology; each flag flips back on by itself once the
    section gains data, and the UI keeps a "показать все разделы" switch, so nothing
    is ever actually lost."""
    topo = _net_conf().get("TOPOLOGY", "loop")
    devs = s.get("devices", {}) or {}
    return {
        "subscriptions": len(s.get("subscriptions", [])) > 0,
        "groups":        len(s.get("groups", [])) > 0,
        "adblock":       bool(s.get("adblock", {}).get("enabled")),
        "alerts":        bool(s.get("alerts", {}).get("enabled")),
        # inline hides every client behind the router's single IP (double NAT), so
        # per-device policies cannot work and the page only lists ARP neighbours
        "devices":       topo != "inline" or any(d.get("policy") not in (None, "inherit")
                                                 for d in devs.values()),
        # the router-setup guide is a loop concept; in inline nothing is configured there
        "router":        topo != "inline",
    }

_prev: dict = {}
def get_speeds() -> dict:
    global _prev
    iface = _get_lan_if(); now = time.time()
    try:
        rx = int(Path(f"/sys/class/net/{iface}/statistics/rx_bytes").read_text())
        tx = int(Path(f"/sys/class/net/{iface}/statistics/tx_bytes").read_text())
    except Exception: return {"rx_bps": 0, "tx_bps": 0}
    p = _prev.get(iface, (now, rx, tx)); dt = max(now - p[0], 0.1)
    _prev[iface] = (now, rx, tx)
    return {"rx_bps": max(0, (rx - p[1]) / dt), "tx_bps": max(0, (tx - p[2]) / dt)}

_prev_cpu_stats: list = []
def _read_cpu_stats() -> list:
    cores = []
    try:
        for line in Path("/proc/stat").read_text().split("\n"):
            if re.match(r"^cpu\d", line):
                parts = line.split(); vals = [int(x) for x in parts[1:8]]
                total = sum(vals); idle = vals[3] + (vals[4] if len(vals) > 4 else 0)
                cores.append((total, idle))
    except Exception: pass
    return cores

def get_system_info() -> dict:
    global _prev_cpu_stats
    curr = _read_cpu_stats(); cpu_pcts = []
    if _prev_cpu_stats and len(_prev_cpu_stats) == len(curr):
        for (ct, ci), (pt, pi) in zip(curr, _prev_cpu_stats):
            dt = ct - pt
            pct = max(0.0, min(100.0, (1 - (ci - pi) / dt) * 100)) if dt > 0 else 0.0
            cpu_pcts.append(round(pct, 1))
    else: cpu_pcts = [0.0] * len(curr)
    _prev_cpu_stats = curr
    mem_total = mem_used = 0
    try:
        m: dict = {}
        for line in Path("/proc/meminfo").read_text().split("\n"):
            if ":" in line:
                k, v = line.split(":", 1); m[k.strip()] = int(v.strip().split()[0]) * 1024
        mem_total = m.get("MemTotal", 0); mem_used = mem_total - m.get("MemAvailable", 0)
    except Exception: pass
    disk_total = disk_used = disk_free = 0
    try:
        du = shutil.disk_usage("/")
        disk_total, disk_used, disk_free = du.total, du.used, du.free
    except Exception: pass
    disk = {"total": disk_total, "used": disk_used, "free": disk_free}
    disk.update(_disk_device_info())
    return {"cpu": cpu_pcts, "mem": {"total": mem_total, "used": mem_used},
            "disk": disk}

def _disk_device_info() -> dict:
    """Physical size of the disk backing "/" and the part of it not handed to LVM.

    The Ubuntu installer gives the root LV only a fraction of the volume group by
    default, so "/" can be far smaller than the disk actually installed. Without
    this the resources page looks like it is under-reporting the hardware.
    Reads sysfs only, so it needs no root. Returns {} on non-LVM/odd layouts.
    """
    try:
        st = os.stat("/")
        base = "/sys/dev/block/%d:%d" % (os.major(st.st_dev), os.minor(st.st_dev))
        rd = lambda path: int(Path(path).read_text()) * 512
        lv = rd(base + "/size")
        slaves = os.listdir(base + "/slaves")
        if not slaves:
            return {}
        part = slaves[0]
        part_bytes = rd("/sys/class/block/%s/size" % part)
        disk = os.path.realpath("/sys/class/block/" + part).split("/")[-2]
        return {"device": disk,
                "device_total": rd("/sys/class/block/%s/size" % disk),
                "unallocated": max(0, part_bytes - lv)}
    except Exception:
        return {}

def get_xray_core_version() -> str:
    if not hasattr(get_xray_core_version, "_cache"):
        try:
            r = subprocess.run([str(BASE / "bin" / "xray"), "version"],
                               capture_output=True, text=True, timeout=5)
            first = r.stdout.strip().splitlines()[0] if r.stdout.strip() else ""
            m = re.search(r"Xray\s+([\d.]+)", first)
            get_xray_core_version._cache = m.group(1) if m else first[:40] or "?"
        except Exception: get_xray_core_version._cache = "?"
    return get_xray_core_version._cache

def get_xray_state() -> str:
    """
    The headline indicator, and it now reports a measurement.

    It used to say "connected" whenever the service was running and a key was
    configured -- which is a statement about the configuration file, not about
    the network. During the September outage it stayed green for a day while
    nothing resolved and nothing left the house. A dashboard that cannot go red
    is decoration.
    """
    r = subprocess.run(["systemctl", "is-active", "shunt"], capture_output=True, text=True)
    if r.stdout.strip() != "active":
        fire_alert("vpn_down", "shunt service not active")
        return "stopped"
    s = load_settings()
    # AdGuard VPN can be the egress instead of a key-based server; without
    # counting it the dashboard reports "no key" while every packet is in fact
    # being tunnelled, which reads as if the gateway were wide open.
    has_egress = bool(_eg.candidates(s))
    if not has_egress:
        return "no_key"
    # One consultation of the measurement, whichever egress is configured.
    # Asking twice in two branches is how the stale case ended up reported as
    # an error in one of them and as "not measured" in the other.
    m = _measured_path()
    if not m.get("known"):
        return "unmeasured"
    return "connected" if m.get("healthy") else "error"

def parse_access_log_line(line: str) -> Optional[dict]:
    ts_m = re.match(r"(\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2})", line)
    ts = ts_m.group(1) if ts_m else ""
    acc_m = re.search(
        r"(\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?)\s+accepted\s+"
        r"(\w+):(.+):(\d+)\s+\[([^\]]+)\]", line)
    if not acc_m: return None
    src, proto, dst, dport, route_info = acc_m.groups()
    # A key egress's loopback port carries only probes of that key -- the
    # gateway measuring itself, not a device of the house.
    if route_info.startswith("in-key-"):
        return None
    parts = route_info.split(" -> ")
    outbound = parts[-1].strip() if len(parts) > 1 else route_info.strip()
    return {"ts": ts, "src": src, "proto": proto.upper(),
            "dst": dst, "dport": int(dport), "outbound": outbound}

# ── Export / Import helpers ────────────────────────────────────────────────────
def _export_file_list() -> list[tuple[Path, str]]:
    entries: list[tuple[Path, str]] = []
    for rel in ["web/main.py", "web/static/index.html",
                "scripts/iptables.sh", "scripts/update-geo.sh",
                "config/settings.json", "config/network.conf"]:
        p = BASE / rel
        if p.exists(): entries.append((p, rel))
    for svc in ("shunt.service", "shunt-web.service"):
        p = Path("/etc/systemd/system") / svc
        if p.exists(): entries.append((p, f"systemd/{svc}"))
    return entries

def _import_dest(arcname: str) -> Optional[Path]:
    name = arcname.lstrip("./")
    if name.startswith("systemd/") and name.endswith(".service"):
        svc = Path(name).name
        if svc in ("shunt.service", "shunt-web.service"):
            return Path("/etc/systemd/system") / svc
    allowed = {"web/main.py", "web/static/index.html",
                "scripts/iptables.sh", "scripts/update-geo.sh",
                "config/settings.json", "config/network.conf"}
    if name in allowed: return BASE / name
    return None

# ─────────────────────────────────────────────────────────────────────────────
# FastAPI Application
# ─────────────────────────────────────────────────────────────────────────────
app = FastAPI(docs_url=None, redoc_url=None)

# Names that resolve through public DNS are the ones a stranger controls. Until
# 2.32.9 the interface answered to any Host, so a web page could point its own
# name at the gateway's address (DNS rebinding) and read the interface from the
# visitor's browser as a same-origin page. Only such names are turned away:
# IP addresses, single-label names (shunt, node, localhost) and the private
# suffixes below cannot be registered by anyone, and names the user set up in
# "Local DNS records" are theirs.
_PRIVATE_SUFFIXES = (".lan", ".local", ".home.arpa", ".internal", ".localhost")
# Captive-portal probes come in under the OS vendor's name by design.
_ANY_HOST_PATHS = ("/generate_204", "/hotspot-detect.html", "/ncsi.txt")

def host_allowed(host_header: str, local_names=()) -> bool:
    h = (host_header or "").strip().lower()
    if not h:
        return True              # no Host at all: not a browser
    if h.startswith("["):        # [v6]:port
        h = h[1:h.find("]")] if "]" in h else h[1:]
    elif h.count(":") == 1:      # name:port or v4:port
        h = h.rsplit(":", 1)[0]
    h = h.rstrip(".")
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        pass
    if "." not in h or h.endswith(_PRIVATE_SUFFIXES):
        return True
    return h in {(n or "").lower().rstrip(".") for n in local_names}

def _local_record_names() -> list:
    try:
        return [r.get("hostname", "") for r in (load_settings().get("dns") or {}).get("local_records", [])]
    except Exception:
        return []

class _HostGuard:
    def __init__(self, inner):
        self.inner = inner

    async def __call__(self, scope, receive, send):
        if scope["type"] in ("http", "websocket") and scope.get("path") not in _ANY_HOST_PATHS:
            host = ""
            for k, v in scope.get("headers") or []:
                if k == b"host":
                    host = v.decode("latin-1")
                    break
            # The settings are read only for a name the cheap test refused.
            if not host_allowed(host) and not host_allowed(host, _local_record_names()):
                if scope["type"] == "websocket":
                    await send({"type": "websocket.close", "code": 1008})
                    return
                body = ("Shunt answers at http://%s or at the gateway's IP address, "
                        "not under the name %s.\n" % (WEB_NAMES[0], host)).encode()
                await send({"type": "http.response.start", "status": 421,
                            "headers": [(b"content-type", b"text/plain; charset=utf-8"),
                                        (b"content-length", str(len(body)).encode())]})
                await send({"type": "http.response.body", "body": body})
                return
        await self.inner(scope, receive, send)

app.add_middleware(_HostGuard)

async def _scheduler_loop() -> None:
    """Run enabled scheduled tasks."""
    await _idle(60)
    while True:
        try:
            s = load_settings()
            for task in s.get("scheduler_tasks", []):
                if not _ft.should_run_now(task):
                    continue
                start = time.time()
                result, detail = await _ft.run_scheduled_task(task, s)
                duration = time.time() - start
                _db.log_scheduler_run(task["id"], task.get("name","?"),
                                      duration, result, detail)
                # Update last_run in settings
                s2 = load_settings()
                for t in s2.get("scheduler_tasks", []):
                    if t["id"] == task["id"]:
                        t["last_run_ts"]  = int(time.time())
                        t["last_result"]  = result
                        t["last_error"]   = detail if result == "error" else ""
                save_settings(s2)
                if result == "error":
                    fire_alert("scheduler_error",
                               f"Task {task.get('name','?')}: {detail}")
        except Exception:
            pass
        await _idle(60)

async def _analytics_loop() -> None:
    """Periodically ingest access.log into SQLite analytics."""
    await _idle(30)
    while True:
        try:
            s = load_settings()
            if s.get("analytics", {}).get("enabled", True):
                ret = s.get("analytics", {}).get("retention_days", 30)
                log_path = LOGS / "access.log"
                await asyncio.get_event_loop().run_in_executor(
                    None, _ft.ingest_access_log, log_path, ret)
        except Exception:
            pass
        await _idle(60)

def _wan_ipv4(settings: dict) -> str:
    """The WAN port's IPv4 address, or "" when there is none to watch."""
    wan = _ft._probe_paths(settings)[0]
    if not wan:
        return ""
    r = subprocess.run(["ip", "-4", "-o", "addr", "show", wan],
                       capture_output=True, text=True, timeout=5)
    parts = r.stdout.split()
    return parts[3].split("/")[0] if len(parts) > 3 else ""


def _tunnel_answers(ip: str, socks: str) -> bool:
    """
    Whether `ip` answers on 443 through the tunnel at all.

    Any reply counts -- an HTTP status, a TLS alert, a certificate that does not
    match a bare address. Only silence (a timeout) or no connection means no.
    """
    if not socks:
        return False
    r = subprocess.run(["curl", "-sk", "-m", "8", "--socks5", socks, "-o", "/dev/null",
                        "-w", "%{http_code}", f"https://{ip}/"],
                       capture_output=True, text=True, timeout=15)
    return (r.stdout.strip() not in ("", "000")) or r.returncode in (35, 51, 58, 60)


def _xray_api(command: str, *args: str) -> subprocess.CompletedProcess:
    """
    One call to the running xray's API. The CLI builds the rules itself before
    sending them, so it has to be told where the geo files are -- without that
    it looks beside its own binary and fails on the first geosite reference.
    """
    return subprocess.run([str(BASE / "bin" / "xray"), "api", command, "-s", XRAY_API, "-t", "20", *args],
                          capture_output=True, text=True, timeout=40,
                          env=dict(os.environ, XRAY_LOCATION_ASSET=str(CFG_DIR)))


def _split_tail(rules: list[dict]) -> tuple[list[dict], list[dict]]:
    """(everything else, the replaceable pair) -- by ruleTag, whatever suffix it carries."""
    is_tail = lambda r: str(r.get("ruleTag", "")).startswith((LIVE_TAG, CATCH_TAG))
    return [r for r in rules if not is_tail(r)], [r for r in rules if is_tail(r)]


def _hot_update_live(settings: dict) -> tuple[bool, str]:
    """
    Put the freeze detector's current addresses into the running xray without
    restarting it. Returns (done, detail); when not done, nothing was touched
    and the change waits for the next ordinary apply, which builds the same rule.

    A whole-config swap through the API is impossible: the CLI expands every
    geo list into the message, and the gateway's rules came to 65.8 MB against
    gRPC's 4 MB. So only the tail is replaced -- the live rule and the catch-all
    after it -- in an order that is never without a catch-all: the new pair is
    appended first, where the old catch-all still shadows it, and the old pair
    is removed after. Measured on a copy of the live rules: 0.5 s, and a
    download running through the swap finished intact.

    Refused unless the only difference between the running config and the new
    one is that pair: anything else (a device policy carrying its own copy of
    the rule, an edit made meanwhile) needs a full apply, and this path must
    never leave the file on disk and the running xray disagreeing.
    """
    new = build_xray_config(settings)
    try:
        cur = json.loads(XCFG.read_text())
    except (OSError, ValueError):
        return False, "no current config"
    if (cur.get("api") or {}).get("listen") != XRAY_API:
        return False, "the running config has no API yet"
    body = lambda c: dict(c, routing=dict(c["routing"], rules=_split_tail(c["routing"]["rules"])[0]))
    if body(new) != body(cur):
        return False, "other changes are pending; they need a full apply"
    new_tail = _split_tail(new["routing"]["rules"])[1]
    if new_tail == _split_tail(cur["routing"]["rules"])[1]:
        return True, "unchanged"
    ls = _xray_api("lsrules")
    if ls.returncode != 0:
        return False, "API unavailable: " + (ls.stderr or ls.stdout).strip()[:120]
    running = sorted(set(re.findall(r"(?:%s|%s)[\w.-]*" % (LIVE_TAG, CATCH_TAG), ls.stdout)))
    if not any(t.startswith(CATCH_TAG) for t in running):
        return False, "the running xray has no tagged catch-all"
    suffix = "-%d" % int(time.time() * 1000)
    add = [dict(r, ruleTag=r["ruleTag"] + suffix) for r in new_tail]
    fd, path = tempfile.mkstemp(suffix=".json")
    try:
        with os.fdopen(fd, "w") as f:
            json.dump({"routing": {"rules": add}}, f)
        a = _xray_api("adrules", "-append", path)
    finally:
        os.unlink(path)
    if a.returncode != 0:
        return False, "adrules failed: " + (a.stderr or a.stdout).strip()[:120]
    r = _xray_api("rmrules", *running)
    if r.returncode != 0:
        # Take the new pair back out: the old one is still in front and still deciding.
        _xray_api("rmrules", *[x["ruleTag"] for x in add])
        return False, "rmrules failed: " + (r.stderr or r.stdout).strip()[:120]
    XCFG.write_text(json.dumps(new, indent=2))
    return True, "replaced in the running xray: %d addresses" % len(_live_addresses(settings))


def _ss_outgoing(wan_ip: str) -> str:
    """
    xray's direct connections, selected by the fwmark it sets on them.

    By mark rather than by `ss -p`: resolving owners walks every process's
    file descriptors and doubled the cost of a sample, and an orphaned socket
    -- where most of the evidence turns up -- has no owner left to name.
    """
    mark = _sockopt()["mark"]
    r = subprocess.run(["ss", "-tniHa", f"src {wan_ip} and fwmark = {mark:#x}/0xffffffff"],
                       capture_output=True, text=True, timeout=10)
    return r.stdout


def _cut_direct(ips: list[str]) -> None:
    """End xray's hanging direct connections to addresses just routed (freezewatch.cut_commands)."""
    for cmd in _fw.cut_commands(ips, _sockopt()["mark"]):
        try:
            subprocess.run(cmd, capture_output=True, timeout=10)
        except (OSError, subprocess.SubprocessError):
            pass


async def _freeze_watch_loop() -> None:
    """
    Route addresses whose direct connections freeze. See freezewatch.py.

    Samples every few seconds (freezewatch.SAMPLE_EVERY): a frozen connection
    shows itself between the client giving up and the kernel giving up on the
    FIN, which is minutes. New finds go into the running xray without a
    restart (_hot_update_live): a restart drops every connection in the house.
    """
    await _idle(45)
    loop = asyncio.get_event_loop()
    tracker = _fw.Tracker()
    wan_ip, wan_checked = "", 0.0
    pending, retry_at, last_expire = False, 0.0, 0.0
    to_cut: set = set()     # newly routed addresses whose direct connections still hang
    while True:
        try:
            cfg = _fw.settings_of(load_settings())
            if not cfg["enabled"]:
                tracker = _fw.Tracker()
                await _idle(30)
                continue
            now = time.time()
            if now - wan_checked > 60:
                wan_ip = await loop.run_in_executor(None, _wan_ipv4, load_settings())
                wan_checked = now
            if wan_ip:
                text = await loop.run_in_executor(None, _ss_outgoing, wan_ip)
                events = tracker.observe(_fw.parse_ss(text, owned=True), now)
                if events:
                    # The resolver's names tell which addresses are one site,
                    # so the site goes into the tunnel whole (freezewatch.record).
                    names = await loop.run_in_executor(None, _dnames.NameMap.load)
                    s = load_settings()
                    before = _fw.routed_live(s.get("discovered", []))
                    s["discovered"], changed = _fw.record(s.get("discovered", []), events, cfg,
                                                          names=names)
                    save_settings(s)
                    to_cut |= _fw.routed_live(s["discovered"]) - before
                    pending = pending or changed
            waiting = _fw.pending(load_settings().get("discovered", []))
            if waiting:
                socks = _ft._probe_paths(load_settings())[1]
                names = await loop.run_in_executor(None, _dnames.NameMap.load)
                for ip in waiting[:5]:
                    ok = await loop.run_in_executor(None, _tunnel_answers, ip, socks)
                    s = load_settings()
                    before = _fw.routed_live(s.get("discovered", []))
                    s["discovered"], changed = _fw.confirm(s.get("discovered", []), ip, ok,
                                                           names=names)
                    save_settings(s)
                    to_cut |= _fw.routed_live(s["discovered"]) - before
                    pending = pending or changed
            if now - last_expire > 3600:
                s = load_settings()
                rows, changed = _fw.expire(s.get("discovered", []), cfg)
                if changed:
                    s["discovered"] = rows
                    save_settings(s)
                    pending = True
                last_expire = now
            if pending and now >= retry_at:
                # Never a restart from here: every restart drops every
                # connection in the house, and on 2026-09-24 the detector's
                # finds turned "at most once per 30 minutes" into nine drops
                # in one morning. What cannot go in live waits for the next
                # ordinary apply, which compiles the same rule.
                done, detail = await loop.run_in_executor(None, _hot_update_live, load_settings())
                pending = not done
                retry_at = now + (60 if done else 600)
                # Only once the rule is live: cut earlier and the browser's
                # retry would go direct again and freeze again.
                if done and to_cut:
                    await loop.run_in_executor(None, _cut_direct, sorted(to_cut))
                    to_cut = set()
        except Exception:
            pass
        await _idle(_fw.SAMPLE_EVERY)


@app.on_event("startup")
async def startup_event():
    _install_stop_hook()
    _wire_features()
    _db.init_db()
    asyncio.create_task(_disk_monitor_loop())
    asyncio.create_task(_xray_fd_watchdog())
    asyncio.create_task(_scheduler_loop())
    asyncio.create_task(_analytics_loop())
    asyncio.create_task(_metrics_loop())
    asyncio.create_task(_egress_fallback_loop())
    asyncio.create_task(_freeze_watch_loop())
    asyncio.create_task(_dns_sync_at_start())


async def _dns_sync_at_start() -> None:
    """
    Once after start: the topology script (apply_topology.py) writes dnsmasq's
    file without the split, and an upgrade brings new rules -- either leaves
    DNS out of line with the route until the next apply.
    """
    await _idle(20)
    await asyncio.get_event_loop().run_in_executor(None, lambda: _sync_dns(load_settings()))

# ── Pydantic Models ────────────────────────────────────────────────────────────
class LoginReq(BaseModel):        username: str; password: str
class ProfileReq(BaseModel):      profile: str
class PwReq(BaseModel):           current: str; new_pw: str
class AaplimgReq(BaseModel):      enabled: bool
class RouteTestReq(BaseModel):    target: str
class IfaceSwitchReq(BaseModel):  name: str
class TopologyReq(BaseModel):
    topology: str                 # loop | inline
    wan_if: str = ""              # required for inline
    lan_if: str = ""              # required
    lan_subnet: str = "192.168.100"  # inline: /24 base for the gateway↔router link
    wan_mac: str = ""             # inline: clone this MAC on WAN (ISP MAC-binding)
class CustomRulesReq(BaseModel):
    # Entries are either "domain:example.com" or {"rule": ..., "enabled": ...};
    # the list is deliberately untyped so an older client that still sends bare
    # strings keeps working. _norm_rules settles the shape, validate_custom_rule
    # settles the text.
    always_direct: list
    always_vpn:    list
class DeviceNameReq(BaseModel):   name: str
class DevicePolicyReq(BaseModel): policy: str
class DNSSettingsReq(BaseModel):
    upstream:      list[str]
    upstream_ru:   list[str]    = []
    cache_size:    int          = 1000
    local_records: list[dict]   = []
class AlertsConfigReq(BaseModel):
    enabled:      bool
    webhook_url:  str           = ""
    events:       list[str]
    cooldown_min: int           = 30
class ExplainReq(BaseModel):
    src_ip:   str
    dst:      str
    dst_port: int
    proto:    str
    outbound: str

# ── Captive Portal ────────────────────────────────────────────────────────────
@app.get("/generate_204")
@app.head("/generate_204")
async def gen204(): return Response(status_code=204)

@app.get("/hotspot-detect.html")
async def hotspot():
    return HTMLResponse("<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>")

@app.get("/ncsi.txt")
async def ncsi(): return Response("Microsoft NCSI")

# ── Auth ───────────────────────────────────────────────────────────────────────
@app.post("/api/login")
async def login(req: LoginReq, resp: Response, request: Request):
    s = load_settings()
    src_ip = request.client.host if request.client else "unknown"
    if (req.username != s["auth"]["username"] or
            not verify_password(req.password, s["auth"]["password_hash"])):
        _login_fail_count[src_ip] = _login_fail_count.get(src_ip, 0) + 1
        if _login_fail_count[src_ip] >= 5:
            fire_alert("login_failed", f"5+ failed logins from {src_ip}")
        raise HTTPException(401, "Invalid credentials")
    _login_fail_count[src_ip] = 0
    # A correct password is the only moment the plaintext exists, so it is the
    # only moment an old hash can be replaced with a salted one. Saved before
    # the token is minted: the signing key depends on the stored hash, and a
    # token issued against the old one would be dead on arrival.
    if is_legacy_hash(s["auth"]["password_hash"]):
        s["auth"]["password_hash"] = hash_password(req.password)
        save_settings(s)
    tok = make_token(req.username)
    resp.set_cookie("token", tok, max_age=86400, httponly=True, samesite="lax")
    return {"ok": True, "token": tok}

@app.post("/api/logout")
async def logout(resp: Response):
    resp.delete_cookie("token"); return {"ok": True}

@app.get("/api/auth-check")
async def auth_check(u: str = Depends(auth_dep)):
    return {"ok": True, "user": u}

@app.get("/api/version")
async def get_version(u: str = Depends(auth_dep)):
    return {"version": VERSION, "xray_core": get_xray_core_version()}

# ── Status ─────────────────────────────────────────────────────────────────────
@app.get("/api/status")
async def get_status(u: str = Depends(auth_dep)):
    s = load_settings(); speeds = get_speeds(); state = get_xray_state()
    gw = _get_lan_ip() or "?"
    vpn_meta = None
    egress = None
    ident = _eg.active(s)
    if ident:
        location = (s.get("adguard") or {}).get("location") if ident == "adguard" else None
        if _eg.is_key(ident):
            # The key's server, for the status line; the key itself never leaves.
            try:
                _, vpn_meta = parse_key(_eg.key_server(s, ident)["key"])
                location = "%s · %s" % (vpn_meta["protocol"], vpn_meta["server"])
            except Exception:
                vpn_meta = None
        egress = {"kind": "key" if _eg.is_key(ident) else ident, "id": ident,
                  "label": _eg.label(s, ident), "location": location}
    return {"state": state, "egress": egress,
            "auto_fallback": bool(s.get("auto_fallback")),
            "egress_active": _eg.active(s),
            "egress_primary": (_eg.candidates(s) or [None])[0],
            "egress_reserves": [_eg.label(s, e) for e in _eg.candidates(s)[1:]],
            "fptn_enabled": bool((s.get("fptn") or {}).get("enabled")),
            "in_fallback": bool(s.get("fallback_saved_profile")),
            "fallback_saved_profile": s.get("fallback_saved_profile"),
            "gateway_ip": gw, "web_name": WEB_NAMES[0], "profile": s.get("profile", "all_except_ru"),
            "topology": _net_conf().get("TOPOLOGY", "loop"), "mgmt_ip": _get_mgmt_ip(),
            "nav": _nav_flags(s),
            "vpn": vpn_meta, "geo_updated": s.get("geo_updated"), "speeds": speeds,
            "force_aaplimg_vpn": _profiles.effective(s)["apple_vpn"],
            "realtime_direct": _profiles.effective(s)["realtime_direct"],
            "wan_change": _recent_wan_change(),
            "attention": _active_attention()[:4],
            "vpn_server_count": len(_eg.key_servers(s))}

def _recent_wan_change(within_hours: int = 24) -> dict | None:
    """
    The last time the provider moved us, if it was recent enough to explain
    something the household noticed.

    Written by the health monitor, read here: two processes, one small file,
    because the thing worth reporting is observed once a minute and the
    interface is not always running when it happens.
    """
    try:
        hist = json.loads((LOGS / "wan-changes.json").read_text())
    except (OSError, ValueError):
        return None
    if not isinstance(hist, list) or not hist:
        return None
    cutoff = time.time() - within_hours * 3600
    recent = [h for h in hist if isinstance(h, dict) and h.get("ts", 0) >= cutoff]
    if not recent:
        return None
    last = recent[-1]
    return {"when": last.get("when"), "from": last.get("from"),
            "to": last.get("to"), "count": len(recent),
            "different_server": bool(last.get("different_server")),
            "server_from": last.get("server_from"),
            "server_to": last.get("server_to")}

@app.get("/api/wan/changes")
async def wan_changes(u: str = Depends(auth_dep)):
    """Every address the provider has handed this gateway, most recent last."""
    try:
        hist = json.loads((LOGS / "wan-changes.json").read_text())
    except (OSError, ValueError):
        hist = []
    return {"changes": hist if isinstance(hist, list) else [],
            "recent": _recent_wan_change()}

# ── Automatic fallback to direct routing ──────────────────────────────────────
def _socks_probe(host: str, port) -> bool:
    """True while a SOCKS egress still carries traffic. Same two targets the
    watchdog uses, so every component agrees on what 'egress alive' means."""
    sock = "%s:%s" % (host, port)
    for url, want in (("http://cp.cloudflare.com/generate_204", "204"),
                      ("https://api.ipify.org", "200")):
        try:
            r = subprocess.run(["curl", "-s", "-o", "/dev/null", "-m", "8",
                                "-w", "%{http_code}", "--socks5", sock, url],
                               capture_output=True, text=True, timeout=12)
            if r.stdout.strip() == want:
                return True
        except Exception:
            pass
    return False


def _egress_probe() -> bool:
    """Is the AdGuard egress alive? Kept for callers that ask about AdGuard by name."""
    return _probe_egress("adguard")


def _probe_egress(ident: str, settings: Optional[dict] = None) -> bool:
    host, port = _eg.socks(settings or load_settings(), ident)
    return _socks_probe(host, port)


async def _egress_fallback_loop() -> None:
    """Keep traffic flowing by walking down the user's ladder of egresses.

    The order is the user's (egresses.py; AdGuard first, the own cascade next,
    FPTN last until they say otherwise). The first enabled egress is the
    primary and always wins when alive; while it is dead, the first live
    reserve in order carries the house, and a better reserve that recovers
    takes over from a worse one. Direct routing is the last rung --
    unencrypted, so it is only reached when every tunnel is gone.

    Motivated by the 2026-09-03 outage: the AdGuard tunnel was dead for 6h34m
    while the ISP link stayed healthy the whole time (391 probe failures, each
    recording `ISP-gw loss=0%`), and every foreign destination was unreachable
    all night although working paths existed.
    """
    await _idle(90)
    fails = 0
    loop = asyncio.get_event_loop()
    while True:
        try:
            s = load_settings()
            if s.get("auto_fallback"):
                probed: dict[str, bool] = {}

                def alive(ident: str) -> bool:
                    if ident not in probed:
                        probed[ident] = _probe_egress(ident, s)
                    return probed[ident]

                ident, fails, action = await loop.run_in_executor(
                    None, lambda: _eg.decide(s, alive, fails))
                saved = s.get("fallback_saved_profile")
                if action in ("restore", "switch"):
                    old_s = dict(s)
                    s["egress_active"] = ident
                    if saved:
                        s["profile"] = saved
                        s["fallback_saved_profile"] = None
                    save_settings(s)
                    await loop.run_in_executor(
                        None, lambda: apply_config(s, "egress_" + action + "_" + ident,
                                                   _pre_settings=old_s))
                    label = _eg.label(s, ident)
                    fire_alert("failover_executed",
                               ("Основной выход снова работает: " if action == "restore"
                                else "Основной выход не отвечает — переключено на ") + label)
                elif action == "direct" and not saved and s.get("profile") != "direct":
                    # Every tunnel gone: routing direct beats no internet, but it is
                    # unencrypted, so it is the last resort only.
                    old_s = dict(s)
                    s["fallback_saved_profile"] = s.get("profile", "all_except_ru")
                    s["profile"] = "direct"
                    save_settings(s)
                    await loop.run_in_executor(
                        None, lambda: apply_config(s, "egress_fallback_direct",
                                                   _pre_settings=old_s))
                    fire_alert("failover_executed", "Все выходы не отвечают — трафик идёт напрямую")
        except Exception:
            pass
        await _idle(60)



# Server names as the FPTN client reports them. It matches --preferred-server
# exactly and falls back to auto-selection in silence when a name is unknown, so
# guessing region words like "usa" quietly lands you in Poland. This copy was
# transcribed from the vendor's client and is only the fallback now: the token
# carries the real list, and by Sep 25 this one had three servers that no longer
# existed and was missing six, including two of the fastest.
FPTN_SERVERS = {
    "premium": ["Norway-Premium", "Finland-Premium", "Czechia-Premium",
                "Austria-Premium", "Poland-Premium", "France-Premium",
                "Netherlands-Premium", "Germany-Premium", "Sweden-Premium",
                "Russia-Premium-17(Finland)", "Russia-Premium-20(Finland)",
                "Russia-Premium-21(Finland)", "Russia-Premium-22(Finland)",
                "Russia-Premium-23(France)", "Russia-Premium-24(France)"],
    "regular": ["USA-1", "USA-2", "Denmark-1", "Turkey-1",
                "Netherlands-1", "Netherlands-2", "Netherlands-3",
                "Germany-1", "Germany-2",
                "France-1", "France-2", "France-3", "France-4", "France-5",
                "Finland-1", "Finland-2", "Finland-3",
                "Poland-1", "Poland-2", "Poland-3",
                "Czechia-1", "Czechia-2", "Czechia-3", "Vietnam-1"],
    "restricted": ["Russia-Moscow"],
}
FPTN_SERVER_FILE = CFG_DIR / "fptn-server"


def _decode_fptn_token(token: str) -> Optional[dict]:
    """The token is "fptn:" + base64 JSON, or "fptnb:" + base64 of the same JSON
    brotli-compressed. Python has no brotli here, but the system library does."""
    prefix, _, body = token.strip().partition(":")
    if not prefix.startswith("fptn") or not body:
        return None
    try:
        raw = base64.b64decode(body + "=" * (-len(body) % 4))
        if prefix == "fptnb":
            import ctypes
            lib = ctypes.CDLL("libbrotlidec.so.1")
            out = ctypes.create_string_buffer(1 << 20)
            size = ctypes.c_size_t(len(out))
            if lib.BrotliDecoderDecompress(ctypes.c_size_t(len(raw)), raw,
                                           ctypes.byref(size), out) != 1:
                return None
            raw = out.raw[:size.value]
        data = json.loads(raw)
    except Exception:
        return None
    return data if isinstance(data, dict) else None


def _fptn_servers() -> tuple[dict, str]:
    """Selectable servers grouped for the page, and where the list came from.
    Only names leave this function: the token also holds the login and password.
    The censored-zone servers are left out -- the client refuses them by name."""
    try:
        data = _decode_fptn_token(FPTN_TOKEN.read_text())
    except OSError:
        data = None
    names = [s.get("name") for s in (data or {}).get("servers") or []
             if isinstance(s, dict) and isinstance(s.get("name"), str)]
    if not names:
        return FPTN_SERVERS, "builtin"
    return {"premium": [n for n in names if "premium" in n.lower()],
            "regular": [n for n in names if "premium" not in n.lower()]}, "token"
# Renamed with everything else on Sep 5; the old name no longer resolves, so the
# page read "inactive" and a server change never restarted the client.
FPTN_UNIT = "shunt-driver@fptn"
FPTN_TOKEN = Path("/etc/fptn-client/token")
# What the vendor's bot hands out: "fptn:" or "fptnb:" and base64. Anything else
# pasted here (a chat message, a link) would only make the client fail to log in.
_FPTN_TOKEN_RE = re.compile(r"^fptn[a-z]*:[A-Za-z0-9+/=_-]{64,8192}$")


class SystemActionReq(BaseModel):
    confirm: bool = False


@app.post("/api/system/restart-services")
async def restart_services(req: SystemActionReq, u: str = Depends(auth_dep)):
    """Restart the traffic stack. Detached via systemd-run so the answer reaches
    the browser before the restart drops the caller's own connection — the web
    UI is reached through this very gateway."""
    if not req.confirm:
        raise HTTPException(400, "confirm required")
    subprocess.run(
        ["systemd-run", "--unit=gw-restart-services", "--collect", "/bin/sh", "-c",
         "sleep 1; systemctl restart shunt sing-box dnsmasq shunt-dohproxy adguardvpn"],
        capture_output=True)
    return {"ok": True, "action": "restart-services"}


@app.post("/api/system/reboot")
async def reboot_gateway(req: SystemActionReq, u: str = Depends(auth_dep)):
    """Full reboot. Deliberately the second-class action: in every incident so
    far a reboot either did not help or, on Sep 4, came back with a routing rule
    missing and took Russian sites down until it was found."""
    if not req.confirm:
        raise HTTPException(400, "confirm required")
    subprocess.run(
        ["systemd-run", "--unit=gw-reboot", "--collect", "/bin/sh", "-c",
         "sleep 3; systemctl reboot"], capture_output=True)
    return {"ok": True, "action": "reboot"}


class AdguardProtoReq(BaseModel):
    protocol: str


@app.post("/api/adguard/protocol")
async def set_adguard_protocol(req: AdguardProtoReq, u: str = Depends(auth_dep)):
    """auto | http2 | quic. QUIC is the faster default but reaches the backend
    over HTTP/3; with no IPv6 route on this box that path dead-ends and the
    client can never fetch its server list, which is what kept it disconnected
    for 6.5 hours on Sep 3."""
    if req.protocol not in ("auto", "http2", "quic"):
        raise HTTPException(400, "protocol must be auto, http2 or quic")
    r = subprocess.run(_AGVPN + ["config", "set-protocol", req.protocol],
                       capture_output=True, text=True, timeout=25)
    if r.returncode != 0:
        raise HTTPException(500, (r.stderr or r.stdout or "failed")[:200])
    subprocess.run(["systemctl", "restart", "adguardvpn"], capture_output=True)
    return {"ok": True, "protocol": req.protocol}


class FptnReq(BaseModel):
    enabled: Optional[bool] = None
    server: Optional[str] = None


@app.get("/api/fptn")
async def get_fptn(u: str = Depends(auth_dep)):
    s = load_settings()
    fp = s.get("fptn") or {}
    try:
        current = FPTN_SERVER_FILE.read_text().strip()
    except Exception:
        current = "USA-2"
    r = subprocess.run(["systemctl", "is-active", FPTN_UNIT],
                       capture_output=True, text=True)
    svc = r.stdout.strip()
    # "active" only says the client process is up; while its server refuses the
    # login it is up for ~45 s at a time and carries nothing. A short look through
    # the bridge tells the two apart.
    alive = False
    if svc == "active":
        sock = "%s:%s" % (fp.get("socks_host", "192.168.244.2"), fp.get("socks_port", 1082))
        try:
            p = await asyncio.create_subprocess_exec(
                "curl", "-s", "-o", "/dev/null", "-m", "4", "-w", "%{http_code}",
                "--socks5", sock, "http://cp.cloudflare.com/generate_204",
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
            out, _ = await p.communicate()
            alive = out.decode().strip() == "204"
        except Exception:
            pass
    servers, source = _fptn_servers()
    try:
        token_updated = int(FPTN_TOKEN.stat().st_mtime)
    except OSError:
        token_updated = None
    return {"enabled": bool(fp.get("enabled")), "server": current,
            "service": svc, "alive": alive, "servers": servers,
            "servers_source": source,
            "token_updated": token_updated,
            "active": _eg.active(s) == "fptn"}


@app.post("/api/fptn")
async def set_fptn(req: FptnReq, u: str = Depends(auth_dep)):
    s = load_settings()
    fp = dict(s.get("fptn") or {})
    if req.server is not None:
        known = sum(_fptn_servers()[0].values(), [])
        if req.server not in known:
            raise HTTPException(400, "Unknown server name")
        FPTN_SERVER_FILE.write_text(req.server + "\n")
    if req.enabled is not None:
        fp["enabled"] = req.enabled
    fp.setdefault("socks_host", "192.168.244.2")
    fp.setdefault("socks_port", 1082)
    s["fptn"] = fp
    save_settings(s)
    # enable/disable and (re)start so a new server name takes effect
    if fp.get("enabled"):
        subprocess.run(["systemctl", "enable", "--now", FPTN_UNIT],
                       capture_output=True)
        if req.server is not None:
            subprocess.run(["systemctl", "restart", FPTN_UNIT], capture_output=True)
    else:
        subprocess.run(["systemctl", "disable", "--now", FPTN_UNIT],
                       capture_output=True)
    return {"ok": True, "enabled": fp.get("enabled"), "server": req.server}


class FptnTokenReq(BaseModel):
    token: str


@app.post("/api/fptn/token")
async def set_fptn_token(req: FptnTokenReq, u: str = Depends(auth_dep)):
    """Replace the access token. The old one is kept beside it, since a token that
    turns out not to log in is otherwise gone; the token itself never goes back
    to the page."""
    token = re.sub(r"\s+", "", req.token or "")
    if not _FPTN_TOKEN_RE.match(token):
        raise HTTPException(400, "Это не похоже на токен FPTN: он начинается с «fptn:» или «fptnb:»")
    FPTN_TOKEN.parent.mkdir(parents=True, exist_ok=True)
    if FPTN_TOKEN.exists():
        prev = FPTN_TOKEN.with_name("token.prev")
        prev.write_bytes(FPTN_TOKEN.read_bytes())
        os.chmod(prev, 0o600)
    tmp = FPTN_TOKEN.with_name("token.new")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(token + "\n")
    os.replace(tmp, FPTN_TOKEN)
    restarted = False
    if (load_settings().get("fptn") or {}).get("enabled"):
        # an explicit restart also resets the unit's retry backoff
        subprocess.run(["systemctl", "restart", FPTN_UNIT], capture_output=True)
        restarted = True
    return {"ok": True, "restarted": restarted}


# ── Remote access (docs/REMOTE_ACCESS.md) ─────────────────────────────────────
# A reverse ssh from the host to a server the owner keeps, so the gateway's own
# sshd can be reached while the owner is away. Off unless switched on here.
# The private key is made on the gateway and never comes back to the page.

_ra_sshd_warn: dict = {"at": 0.0, "on": False}


def _ra_chown(path: Path) -> None:
    import pwd
    try:
        pw = pwd.getpwnam(_ra.ACCOUNT)
        os.chown(path, pw.pw_uid, pw.pw_gid)
    except (KeyError, OSError):
        pass


def _ra_fingerprint(path: Path) -> Optional[str]:
    try:
        r = subprocess.run(["ssh-keygen", "-l", "-f", str(path)],
                           capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if r.returncode != 0:
        return None
    parts = r.stdout.split()
    return parts[1] if len(parts) > 1 else None


def _ra_password_auth() -> bool:
    """Cached for ten minutes: `sshd -T` is not free and the answer rarely moves."""
    now = time.time()
    if now - _ra_sshd_warn["at"] > 600:
        try:
            r = subprocess.run(["sshd", "-T"], capture_output=True, text=True, timeout=10)
            _ra_sshd_warn["on"] = _ra.password_auth_on(r.stdout)
        except (OSError, subprocess.TimeoutExpired):
            _ra_sshd_warn["on"] = False
        _ra_sshd_warn["at"] = now
    return _ra_sshd_warn["on"]


def _ra_unit(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["systemctl", *args, _ra.UNIT], capture_output=True, text=True)


def _ra_state(s: dict) -> dict:
    cfg = _ra.config(s)
    try:
        pub = _ra.KEY.with_suffix(".pub").read_text().strip()
    except OSError:
        pub = ""
    has_key = bool(pub) and _ra.KEY.exists()
    host_fp = _ra_fingerprint(_ra.KNOWN_HOSTS) if _ra.KNOWN_HOSTS.exists() else None
    active = _ra_unit("is-active").stdout.strip()
    try:
        st = json.loads(_ra.STATUS.read_text())
    except (OSError, ValueError):
        st = {}
    if not cfg["enabled"]:
        st = {"state": "off"}
    elif active != "active":
        # Switched on but not running: say so rather than show a stale line.
        miss = _ra.missing(cfg, has_key, bool(host_fp))
        st = ({"state": "no_config", "missing": miss} if miss
              else {"state": "failing", "reason": "unknown"})
    labels = {e: _eg.label(s, e) for e in _eg.order(s)}
    return {
        **cfg,
        "has_key": has_key,
        "public_key": pub,
        "authorized_keys": _ra.authorized_keys_line(pub, cfg["remote_port"]) if pub else "",
        "host_key_fingerprint": host_fp,
        "missing": _ra.missing(cfg, has_key, bool(host_fp)),
        "service": active,
        "status": st,
        "status_text": _ra.status_text(st, time.time(), labels),
        "roads": [{"id": _ra.AUTO, "label": "автоматически (выходы по порядку, затем путь дома)"},
                  {"id": _ra.HOUSE, "label": _ra.road_label(_ra.HOUSE)}]
                 + [{"id": e, "label": labels[e]} for e in _eg.order(s)],
        "password_auth_warning": _ra_password_auth(),
    }


@app.get("/api/remote-access")
async def get_remote_access(u: str = Depends(auth_dep)):
    return _ra_state(load_settings())


class RemoteAccessReq(BaseModel):
    enabled: Optional[bool] = None
    host: Optional[str] = None
    port: Optional[int] = None
    user: Optional[str] = None
    remote_port: Optional[int] = None
    via: Optional[str] = None
    hosts: Optional[dict] = None


@app.post("/api/remote-access")
async def set_remote_access(req: RemoteAccessReq, u: str = Depends(auth_dep)):
    s = load_settings()
    before = _ra.config(s)
    raw = req.model_dump() if hasattr(req, "model_dump") else req.dict()
    data = {k: v for k, v in raw.items() if v is not None}
    clean, errors = _ra.validate(data)
    if "via" in clean and clean["via"] not in (_ra.AUTO, _ra.HOUSE, *_eg.order(s)):
        errors.append("Неизвестный путь")
    known_roads = (_ra.HOUSE, *_eg.order(s))
    if any(r not in known_roads for r in clean.get("hosts", {})):
        errors.append("Адрес для пути: неизвестный путь")
    if errors:
        raise HTTPException(400, "; ".join(errors))
    cfg = {**before, **clean}
    if cfg["enabled"]:
        miss = _ra.missing(cfg, _ra.KEY.exists(), _ra.KNOWN_HOSTS.exists())
        if miss:
            raise HTTPException(400, "Чтобы включить, нужны: " + ", ".join(miss))
    s["remote_access"] = cfg
    save_settings(s)
    if cfg["enabled"]:
        _ra_unit("enable")
        # A change of server, port or road needs a new session; a save that
        # changes nothing must not cut the session the owner may be using.
        if not before["enabled"] or any(before[k] != cfg[k] for k in
                                        ("host", "port", "user", "remote_port", "via", "hosts")):
            _ra_unit("restart")
    else:
        _ra_unit("disable", "--now")
    return _ra_state(load_settings())


class RemoteAccessKeyReq(BaseModel):
    replace: bool = False


@app.post("/api/remote-access/key")
async def make_remote_access_key(req: RemoteAccessKeyReq, u: str = Depends(auth_dep)):
    """Make the gateway's key. The private half stays in /var/lib/shunt-ra;
    only the public half and the authorized_keys line go back."""
    if _ra.KEY.exists() and not req.replace:
        raise HTTPException(409, "Ключ уже есть; замена отключит шлюз от сервера, "
                                 "пока новый ключ не добавлен в authorized_keys")
    _ra.HOME.mkdir(parents=True, exist_ok=True)
    os.chmod(_ra.HOME, 0o700)
    _ra_chown(_ra.HOME)
    for p in (_ra.KEY, _ra.KEY.with_suffix(".pub")):
        try:
            p.unlink()
        except OSError:
            pass
    r = subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "",
                        "-C", f"{_ra.ACCOUNT}@{socket.gethostname()}", "-f", str(_ra.KEY)],
                       capture_output=True, text=True, timeout=30)
    if r.returncode != 0:
        raise HTTPException(500, "ssh-keygen: " + (r.stderr.strip() or "ошибка"))
    os.chmod(_ra.KEY, 0o600)
    for p in (_ra.KEY, _ra.KEY.with_suffix(".pub")):
        _ra_chown(p)
    s = load_settings()
    if _ra.config(s)["enabled"]:
        _ra_unit("restart")
    return _ra_state(s)


class RemoteAccessHostKeyReq(BaseModel):
    text: str


@app.post("/api/remote-access/host-key")
async def set_remote_access_host_key(req: RemoteAccessHostKeyReq, u: str = Depends(auth_dep)):
    """Pin the server's host key. There is no trust on first use: the ssh
    refuses any server whose key is not this one."""
    line = _ra.normalize_host_key(req.text)
    if not line:
        raise HTTPException(400, "Это не похоже на ключ сервера: нужна строка вида "
                                 "«ssh-ed25519 AAAA…», например из ssh-keyscan")
    _ra.HOME.mkdir(parents=True, exist_ok=True)
    tmp = _ra.KNOWN_HOSTS.with_name("known_hosts.new")
    tmp.write_text(line + "\n")
    if not _ra_fingerprint(tmp):
        tmp.unlink(missing_ok=True)
        raise HTTPException(400, "ssh-keygen не принял этот ключ")
    os.chmod(tmp, 0o644)
    _ra_chown(tmp)
    os.replace(tmp, _ra.KNOWN_HOSTS)
    s = load_settings()
    if _ra.config(s)["enabled"]:
        _ra_unit("restart")
    return _ra_state(s)


class AutoFallbackReq(BaseModel):
    enabled: bool


@app.post("/api/auto-fallback")
async def set_auto_fallback(req: AutoFallbackReq, u: str = Depends(auth_dep)):
    s = load_settings(); old_s = dict(s)
    s["auto_fallback"] = req.enabled
    restored = None
    if not req.enabled and s.get("fallback_saved_profile"):
        restored = s["fallback_saved_profile"]
        s["profile"] = restored
        s["fallback_saved_profile"] = None
    save_settings(s)
    if restored:
        apply_config(s, "auto_fallback_off", _pre_settings=old_s)
    return {"ok": True, "enabled": req.enabled, "restored_profile": restored}


# ── Egresses: order and the own cascade ───────────────────────────────────────
# Two targets, asked at once: an egress is alive if either answers. Cloudflare
# meets traffic from its own WARP at cp.cloudflare.com with a 403 bot
# challenge, so WARP looked dead on the page while it carried Google
# (2026-12-09); Google's check is the one the watchdog's keepalive uses.
QUICK_TARGETS = ("http://cp.cloudflare.com/generate_204", "https://www.google.com/generate_204")


async def _quick_204(sock: str, url: str, timeout: int) -> bool:
    try:
        p = await asyncio.create_subprocess_exec(
            "curl", "-s", "-o", "/dev/null", "-m", str(timeout), "-w", "%{http_code}",
            "--socks5-hostname", sock, url,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
        out, _ = await p.communicate()
        return out.decode().strip() == "204"
    except Exception:
        return False


async def _quick_alive(host: str, port: int, timeout: int = 3) -> bool:
    sock = "%s:%s" % (host, port)
    tasks = [asyncio.ensure_future(_quick_204(sock, u, timeout)) for u in QUICK_TARGETS]
    try:
        for t in asyncio.as_completed(tasks):
            if await t:
                return True
        return False
    finally:
        for t in tasks:
            t.cancel()


def _probe_timeout(settings: dict, ident: str) -> int:
    """
    Seconds a quick check may take. An egress that rides another one -- WARP
    through AmneziaWG, two SOCKS hops and ~290 ms each way -- answers in
    1.4-2.4 s and sometimes more; at 3 s the page called it dead while it
    carried Google for the house (2026-10-21).
    """
    return 6 if _eg.catalog(settings).get(ident, {}).get("via") else 3


def _unit_state(unit: str) -> str:
    r = subprocess.run(["systemctl", "is-active", unit], capture_output=True, text=True)
    return r.stdout.strip() or "unknown"


# Where each egress's bytes can be counted. AdGuard's CLI is a local process,
# so the accounting chain counts its SOCKS port; the isolated egresses each
# have a veth to their namespace, whose host side sends what goes out (tx) and
# receives what comes back (rx). A key egress is xray's own outbound and has
# neither. Drivers (egress_run.py) name their host-side veth vd<slot>:
# FPTN's is vd0, AmneziaWG's (and WARP's, on its bridge) vd1, TrustTunnel's vd2;
# the catalog gives each driver's ("iface"). Until 2.32 only AdGuard was
# counted, and the diagnostics page said "not a byte" for as long as the house
# rode the cascade.


def _egress_counter(settings: dict) -> dict:
    ident = _eg.active(settings)
    if not ident:
        return {"kind": "none"}
    label = _eg.label(settings, ident)
    if ident == "adguard":
        return {"kind": "acct", "label": label}
    iface = _eg.fixed().get(ident, {}).get("iface")
    if iface:
        return {"kind": "iface", "iface": iface, "label": label}
    return {"kind": "none", "label": label}


def _egress_prev_path(ident: str) -> Optional[Path]:
    """The previous credentials kept beside the current ones, if any."""
    if ident == "fptn":
        p = FPTN_TOKEN.with_name("token.prev")
    elif ident in _EGRESS_CONFIG_FILE:
        p = _eg.EGRESS_DIR / ident / (_EGRESS_CONFIG_FILE[ident] + ".prev")
    else:
        return None
    return p if p.exists() else None


def _egress_config_facts(ident: str) -> dict:
    """
    What the server-issued file itself sets, so the page can show a user
    override against it. Only these fields are read; keys and passwords in the
    same file never leave this function.
    """
    name = _EGRESS_CONFIG_FILE.get(ident)
    if not name:
        return {}
    try:
        text = (_eg.EGRESS_DIR / ident / name).read_text()
    except OSError:
        return {}
    def field(key: str) -> Optional[str]:
        m = re.search(r"(?mi)^\s*%s\s*=\s*(.+?)\s*$" % key, text)
        return m.group(1).strip().strip('"') if m else None
    if ident == "amnezia":
        mtu = field("MTU")
        return {"mtu": int(mtu) if mtu and mtu.isdigit() else None, "i1": field("I1")}
    return {"protocol": field("upstream_protocol"), "anti_dpi": (field("anti_dpi") or "").lower() == "true"}


def _egress_config_mtime(ident: str) -> Optional[int]:
    name = _EGRESS_CONFIG_FILE.get(ident)
    try:
        return int((_eg.EGRESS_DIR / ident / name).stat().st_mtime) if name else None
    except OSError:
        return None


def _driver_facts(ident: str) -> dict:
    """
    What the page needs to draw a driver's forms from its manifest: each
    input's kind and limits, and for a stored one only whether it is set --
    a token or a config never goes back to the page.
    """
    m = _eg.drivers().get(ident) or {}
    plain = {i["key"] for i in _eg.plain_inputs(m)}
    inputs = []
    for i in m.get("inputs", []):
        d = {k: i[k] for k in ("key", "type", "label", "required", "secret", "default",
                               "choices", "min", "max") if k in i}
        if _eg.stored(i):
            d.update(stored=True, set=(_eg.EGRESS_DIR / ident / i.get("file", i["key"])).is_file())
        else:
            d["param"] = i["key"] in plain
        inputs.append(d)
    signed = _ds().record().get(ident)
    return {"kind": m.get("kind"), "inputs": inputs,
            "via": (m.get("port") or {}).get("host") if m.get("kind") == "port" else None,
            "signed": {"version": signed.get("version")} if signed else None}


@app.get("/api/egresses")
async def get_egresses(u: str = Depends(auth_dep)):
    """Every egress in the user's order, with what it is doing right now."""
    s = load_settings()
    order = _eg.order(s)
    cands = _eg.candidates(s)
    active = _eg.active(s)
    alive = await asyncio.gather(*[_quick_alive(*_eg.socks(s, e), timeout=_probe_timeout(s, e)) for e in order])
    cat = _eg.catalog(s)
    xray = _unit_state("shunt")
    rows = []
    for e, ok in zip(order, alive):
        c = cat[e]
        row = {"id": e, "label": c["label"], "cascade": e in _eg.CASCADE, "kind": "key" if c.get("key") else e,
               "configured": _eg.configured(e), "enabled": _eg.enabled(s, e),
               "primary": bool(cands) and cands[0] == e, "active": e == active,
               "alive": ok, "service": _unit_state(_eg.unit(e)) if c.get("driver") else
               xray if c.get("key") else _unit_state("adguardvpn.service"),
               "socks": "%s:%s" % _eg.socks(s, e),
               "config_updated": _egress_config_mtime(e),
               "prev_available": _egress_prev_path(e) is not None,
               "params": _eg.params(s, e), "pinned": _eg.pinned_rules(s, e),
               "config_facts": _egress_config_facts(e)}
        if c.get("driver"):
            row["driver"] = _driver_facts(e)
        if c.get("key"):
            k = _eg.key_server(s, e)
            row.update(prev_available=bool(k.get("prev_key")), config_updated=k.get("updated"),
                       key=_key_facts(k))
        rows.append(row)
    return {"egresses": rows, "active": active, "auto_fallback": bool(s.get("auto_fallback")),
            "in_fallback": bool(s.get("fallback_saved_profile"))}


_EGRESS_PROBE_LOCK: dict[str, asyncio.Lock] = {}


async def _run(*cmd: str, timeout: float = 20) -> str:
    try:
        p = await asyncio.create_subprocess_exec(*cmd, stdout=asyncio.subprocess.PIPE,
                                                 stderr=asyncio.subprocess.DEVNULL)
        out, _ = await asyncio.wait_for(p.communicate(), timeout)
        return out.decode(errors="replace")
    except Exception:
        return ""


@app.get("/api/egresses/{ident}/probe")
async def probe_egress(ident: str, u: str = Depends(auth_dep)):
    """
    Measure one egress the way the household would feel it: the address the
    world sees (and whose network it is), time to first byte, and a short
    download. Through its own SOCKS port, so a reserve can be measured while
    another egress carries the house.
    """
    if ident not in _eg.catalog(load_settings()):
        raise HTTPException(404, "Нет такого выхода")
    lock = _EGRESS_PROBE_LOCK.setdefault(ident, asyncio.Lock())
    if lock.locked():
        raise HTTPException(429, "Замер этого выхода уже идёт")
    async with lock:
        s = load_settings()
        sock = "%s:%s" % _eg.socks(s, ident)
        curl = ("curl", "-s", "-m", "12", "--socks5-hostname", sock)
        info_raw, ttfb_raw, dl_raw = await asyncio.gather(
            _run(*curl, "https://ipinfo.io/json"),
            _run(*curl, "-o", "/dev/null", "-w", "%{http_code} %{time_starttransfer}",
                 "https://www.google.com/generate_204"),
            _run("curl", "-s", "-m", "25", "--socks5-hostname", sock, "-o", "/dev/null",
                 "-w", "%{size_download} %{time_total}",
                 "https://speed.cloudflare.com/__down?bytes=5000000", timeout=30))
        try:
            info = json.loads(info_raw)
        except ValueError:
            info = {}
        result = {"id": ident, "ip": info.get("ip"), "org": info.get("org"),
                  "city": info.get("city"), "country": info.get("country"),
                  "ttfb_ms": None, "mbit": None, "handshake_age": None}
        parts = ttfb_raw.split()
        if len(parts) == 2 and parts[0] == "204":
            result["ttfb_ms"] = round(float(parts[1]) * 1000)
        parts = dl_raw.split()
        if len(parts) == 2 and float(parts[1]) > 0 and int(float(parts[0])) >= 5000000:
            result["mbit"] = round(float(parts[0]) * 8 / float(parts[1]) / 1e6, 1)
        if ident == "amnezia":
            out = await _run("ip", "netns", "exec", "amnezia", "/opt/shunt/egress/bin/awg",
                             "show", "awg0", "latest-handshakes", timeout=5)
            try:
                t = int(out.split()[1])
                result["handshake_age"] = int(time.time()) - t if t else None
            except (IndexError, ValueError):
                pass
        result["alive"] = bool(result["ip"])
        return result


_EGRESS_CONFIG_FILE = {"amnezia": "awg.conf", "trusttunnel": "endpoint.toml"}


def _check_egress_config(ident: str, text: str) -> None:
    """Refuse what the client would refuse, before it replaces a working config."""
    if ident == "amnezia":
        import sys as _s
        for d in (str(SCRIPT), str(Path(__file__).resolve().parent.parent / "scripts")):
            if d not in _s.path:
                _s.path.insert(0, d)
        import egress_config
        if not re.search(r"(?m)^\s*PrivateKey\s*=", text) or not re.search(r"(?m)^\s*PublicKey\s*=", text):
            raise ValueError("Нет ключей: нужна конфигурация клиента AmneziaWG целиком")
        egress_config.split_awg(text, resolve=lambda h: h)
    else:
        for key in ("hostname", "addresses", "username", "password"):
            if not re.search(r"(?m)^\s*%s\s*=" % key, text):
                raise ValueError("Это не выгрузка TrustTunnel: нет поля %s" % key)


class EgressConfigReq(BaseModel):
    text: str


@app.post("/api/egresses/{ident}/config")
async def set_egress_config(ident: str, req: EgressConfigReq, u: str = Depends(auth_dep)):
    """
    Replace a cascade egress's configuration as issued by the cascade server.
    The previous one is kept beside it; the content never goes back to the
    page -- it carries the private key or the password.
    """
    if ident not in _EGRESS_CONFIG_FILE:
        raise HTTPException(400, "Конфигурация загружается только для выходов своего каскада")
    text = (req.text or "").replace("\r\n", "\n").strip() + "\n"
    if len(text) > 20000:
        raise HTTPException(400, "Слишком большой файл для конфигурации")
    try:
        _check_egress_config(ident, text)
    except ValueError as e:
        raise HTTPException(400, str(e))
    d = _eg.EGRESS_DIR / ident
    d.mkdir(parents=True, exist_ok=True)
    os.chmod(d.parent, 0o700)
    os.chmod(d, 0o700)
    target = d / _EGRESS_CONFIG_FILE[ident]
    if target.exists():
        prev = target.with_name(target.name + ".prev")
        prev.write_bytes(target.read_bytes())
        os.chmod(prev, 0o600)
    tmp = target.with_name(target.name + ".new")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text)
    os.replace(tmp, target)
    restarted = False
    if _eg.enabled(load_settings(), ident):
        subprocess.run(["systemctl", "restart", _eg.unit(ident)], capture_output=True)
        restarted = True
    return {"ok": True, "restarted": restarted}


class EgressParamsReq(BaseModel):
    params: dict


@app.put("/api/egresses/{ident}/params")
async def set_egress_params(ident: str, req: EgressParamsReq, u: str = Depends(auth_dep)):
    """
    The user's own settings for a cascade egress (MTU, I1; protocol, anti-DPI),
    kept apart from the server-issued file and applied over it at every start.
    The egress reconnects; if it carries the house, the house waits a moment.
    """
    if ident not in _eg.CASCADE and not _eg.plain_inputs(_eg.drivers().get(ident) or {}):
        raise HTTPException(400, "У этого выхода нет таких параметров")
    try:
        clean = _eg.clean_params(ident, req.params)
    except ValueError as e:
        raise HTTPException(400, str(e))
    s = load_settings()
    if ident not in _eg.CASCADE:
        # Any other driver: the keys sent change, the rest stay; None is "back
        # to the driver's default".
        merged = _eg.params(s, ident)
        merged.update(clean)
        clean = {k: v for k, v in merged.items() if v is not None}
    s.setdefault("egresses", {}).setdefault(ident, {})["params"] = clean
    save_settings(s)
    restarted = False
    if _eg.enabled(s, ident):
        subprocess.run(["systemctl", "restart", _eg.unit(ident)], capture_output=True)
        restarted = True
    return {"ok": True, "params": clean, "restarted": restarted,
            "was_active": _eg.active(s) == ident}


class EgressInputReq(BaseModel):
    text: str


def _ds():
    """driver_store, imported the way egresses.py imports the runner."""
    _eg._runner()
    import driver_store
    return driver_store


# The last catalog read, so opening the page does not fetch from GitHub each
# time; "Проверить" (refresh) always does.
_signed_cache: dict = {"t": 0.0, "body": None}
_SIGNED_TTL = 600


def _signed_catalog(refresh: bool) -> dict:
    ds = _ds()
    error = None
    if refresh or _signed_cache["body"] is None or time.time() - _signed_cache["t"] > _SIGNED_TTL:
        try:
            m = ds.fetch()
        except ds.Refused as e:
            error = str(e)
            m = ds.accepted()
    else:
        m = ds.accepted()
    body = {"error": error, "serial": None, "issued": None, "drivers": []}
    if m is not None:
        body.update(serial=m["serial"], issued=m["issued"], drivers=ds.offered(m))
    if error is None:
        _signed_cache.update(t=time.time(), body=body)
    return body


@app.get("/api/drivers/signed")
async def get_signed_drivers(refresh: bool = False, u: str = Depends(auth_dep)):
    """
    The drivers the signed component manifest offers and what each would do
    here: install, update, already current, or shipped with Shunt.
    """
    return await asyncio.get_running_loop().run_in_executor(None, _signed_catalog, refresh)


@app.post("/api/drivers/{ident}/install")
async def install_signed_driver(ident: str, u: str = Depends(auth_dep)):
    """
    Install or update a driver the verified manifest names. A new driver is
    off until its page is filled in and it is turned on; an update of a
    running one restarts it.
    """
    ds = _ds()

    def run():
        m = ds.fetch()
        return ds.install(ident, m)
    try:
        res = await asyncio.get_running_loop().run_in_executor(None, run)
    except ds.Refused as e:
        raise HTTPException(400, str(e))
    _signed_cache["body"] = None
    print("signed driver %s %s %s" % ("updated" if res["updated"] else "installed", ident, res["version"]), flush=True)
    return {"ok": True, **res}


@app.delete("/api/drivers/{ident}")
async def remove_signed_driver(ident: str, u: str = Depends(auth_dep)):
    """Remove a driver installed from the manifest; it must be off first."""
    ds = _ds()
    s = load_settings()
    if ident in (s.get("egresses") or {}) and _eg.enabled(s, ident):
        raise HTTPException(400, "Сначала выключите этот выход")
    try:
        ds.remove(ident)
    except ds.Refused as e:
        raise HTTPException(400, str(e))
    _signed_cache["body"] = None
    print("signed driver removed: %s" % ident, flush=True)
    return {"ok": True}


@app.post("/api/egresses/{ident}/input/{key}")
async def set_egress_input(ident: str, key: str, req: EgressInputReq, u: str = Depends(auth_dep)):
    """
    One stored input of a driver -- a file or a secret from its manifest --
    written root-only where the runner reads it, the previous one kept
    beside it. Like a config, it never goes back to the page.
    """
    m = _eg.drivers().get(ident)
    inp = next((i for i in (m or {}).get("inputs", []) if i["key"] == key and _eg.stored(i)), None)
    if inp is None:
        raise HTTPException(404, "У этого выхода нет такого поля")
    text = (req.text or "").replace("\r\n", "\n").strip()
    if not text:
        raise HTTPException(400, "Пустое значение")
    if len(text) > 65536:
        raise HTTPException(400, "Слишком большое значение")
    if inp["type"] != "file" and "\n" in text:
        raise HTTPException(400, "Нужна одна строка")
    if "file" in inp and _EGRESS_CONFIG_FILE.get(ident) == inp["file"]:
        try:
            _check_egress_config(ident, text + "\n")
        except ValueError as e:
            raise HTTPException(400, str(e))
    d = _eg.EGRESS_DIR / ident
    d.mkdir(parents=True, exist_ok=True)
    os.chmod(d.parent, 0o700)
    os.chmod(d, 0o700)
    target = d / inp.get("file", key)
    # FPTN's token is a link to /etc/fptn-client/token, which its own page
    # writes too: the link stays, the file it names is replaced.
    if target.is_symlink():
        target = target.resolve()
    if target.exists():
        prev = target.with_name(target.name + ".prev")
        prev.write_bytes(target.read_bytes())
        os.chmod(prev, 0o600)
    tmp = target.with_name(target.name + ".new")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text + "\n")
    os.replace(tmp, target)
    restarted = False
    if _eg.enabled(load_settings(), ident):
        subprocess.run(["systemctl", "restart", _eg.unit(ident)], capture_output=True)
        restarted = True
    return {"ok": True, "restarted": restarted}


@app.delete("/api/egresses/{ident}/inputs")
async def forget_egress_inputs(ident: str, u: str = Depends(auth_dep)):
    """
    Forget what was uploaded for a driver: every stored input and the
    previous version kept beside it. The egress is switched off first, since
    without them it is not configured. Refused while it carries the house,
    and when it is the last egress switched on -- the house would go direct.
    """
    m = _eg.drivers().get(ident)
    ins = [i for i in (m or {}).get("inputs", []) if _eg.stored(i)]
    if not ins:
        raise HTTPException(404, "У этого выхода нет сохранённых данных")
    if ident == "fptn":
        raise HTTPException(400, "Токен FPTN заменяется на его карточке")
    s = load_settings()
    # The house's egress, and every egress it rides on (WARP rides AmneziaWG):
    # stopping its carrier would cut the house off as surely as stopping it.
    carrying, e = set(), _eg.active(s)
    while e and e not in carrying:
        carrying.add(e)
        e = (_eg.fixed().get(e) or {}).get("via")
    if ident in carrying:
        raise HTTPException(400, "Через этот выход сейчас идёт трафик дома — сначала переключите дом на другой выход")
    if _eg.enabled(s, ident):
        s.setdefault("egresses", {}).setdefault(ident, {})["enabled"] = False
        if not _eg.candidates(s):
            raise HTTPException(400, "Это последний включённый выход: без него весь трафик пошёл бы напрямую")
        save_settings(s)
        unit = _eg.unit(ident)
        if unit:
            subprocess.run(["systemctl", "disable", "--now", unit], capture_output=True)
    d = _eg.EGRESS_DIR / ident
    removed = 0
    for i in ins:
        f = d / i.get("file", i["key"])
        for p in (f, f.with_name(f.name + ".prev")):
            # A link (FPTN's token) is dropped, never the file it names.
            if p.is_symlink() or p.exists():
                p.unlink()
                removed += 1
    try:
        d.rmdir()
    except OSError:
        pass                              # something else lives there: leave it
    print("egress inputs forgotten: %s (%d files)" % (ident, removed), flush=True)
    return {"ok": True, "removed": removed}


@app.post("/api/egresses/{ident}/restore")
async def restore_egress_credentials(ident: str, u: str = Depends(auth_dep)):
    """Swap the current credentials with the previous ones kept beside them."""
    if _eg.is_key(ident):
        s = load_settings(); old_s = copy.deepcopy(s)
        k = _eg.key_server(s, ident)
        if not k or not k.get("prev_key"):
            raise HTTPException(400, "Предыдущей версии нет")
        k["key"], k["prev_key"] = k["prev_key"], k["key"]
        k["updated"] = int(time.time())
        save_settings(s)
        ok, err = apply_config(s, "egress_key_restore", _pre_settings=old_s)
        return {"ok": ok, "error": err or None, "restarted": True}
    prev = _egress_prev_path(ident)
    if prev is None:
        raise HTTPException(400, "Предыдущей версии нет")
    cur = FPTN_TOKEN if ident == "fptn" else _eg.EGRESS_DIR / ident / _EGRESS_CONFIG_FILE[ident]
    tmp = cur.with_name(cur.name + ".swap")
    os.replace(prev, tmp)
    if cur.exists():
        os.replace(cur, prev)
    os.replace(tmp, cur)
    for f in (cur, prev):
        if f.exists():
            os.chmod(f, 0o600)
    s = load_settings()
    restarted = False
    if _eg.enabled(s, ident):
        subprocess.run(["systemctl", "restart", _eg.unit(ident)], capture_output=True)
        restarted = True
    return {"ok": True, "restarted": restarted}


class EgressesReq(BaseModel):
    order: Optional[list[str]] = None
    enabled: Optional[dict[str, bool]] = None


@app.put("/api/egresses")
async def set_egresses(req: EgressesReq, u: str = Depends(auth_dep)):
    """
    The fallback order, and every egress on or off. Configuration -- keys,
    locations, parameters -- lives on the servers page; this is only which
    egresses may carry the house and in what order.
    """
    s = load_settings()
    old_s = copy.deepcopy(s)
    if req.order is not None:
        if sorted(req.order) != sorted(_eg.catalog(s)):
            raise HTTPException(400, "Порядок должен перечислять каждый выход ровно один раз")
        s["egress_order"] = list(req.order)
    known = _eg.catalog(s)
    for e, on in (req.enabled or {}).items():
        if e not in known:
            raise HTTPException(400, "Нет такого выхода")
        if on and not _eg.configured(e):
            raise HTTPException(400, "Для этого выхода ещё нет конфигурации — загрузите её на вкладке «VPN серверы»")
        if e == "adguard":
            s.setdefault("adguard", dict(DEFAULT_SETTINGS["adguard"]))["enabled"] = bool(on)
        elif e == "fptn":
            fp = s.setdefault("fptn", {})
            fp["enabled"] = bool(on)
            fp.setdefault("socks_host", "192.168.244.2")
            fp.setdefault("socks_port", 1082)
        elif _eg.is_key(e):
            _eg.key_server(s, e)["enabled"] = bool(on)
        else:
            if on:
                _eg.ensure_slot(e)        # a driver new to this gateway gets its address now
            s.setdefault("egresses", {}).setdefault(e, {})["enabled"] = bool(on)
    # Switching off the last tunnel would send the whole house out directly
    # without anyone having asked for that -- the one outcome this list exists
    # to prevent.
    if req.enabled and not _eg.candidates(s):
        raise HTTPException(400, "Нельзя выключить последний выход: весь трафик пошёл бы напрямую")
    for e, on in (req.enabled or {}).items():
        unit = known[e].get("unit")
        if unit:
            subprocess.run(["systemctl", "enable" if on else "disable", "--now", unit],
                           capture_output=True)
    # A new primary takes over at once if it is alive; a dead one is left to
    # the fallback loop, which will not move the house onto it.
    primary = (_eg.candidates(s) or [None])[0]
    if primary and primary != _eg.active(s) and await _quick_alive(*_eg.socks(s, primary),
                                                                   timeout=_probe_timeout(s, primary)):
        s["egress_active"] = primary
    save_settings(s)
    applied = None
    if _eg.active(s) != _eg.active(old_s):
        ok, err = apply_config(s, "egress_order", _pre_settings=old_s)
        applied = {"ok": ok, "error": err or None}
    return {"ok": True, "active": _eg.active(s), "order": _eg.order(s), "applied": applied}


# ── Metrics sampler ───────────────────────────────────────────────────────────
_ACCT_RE = re.compile(r"^\s*\d+\s+(\d+)\s+.*?/\* (vpn_up|vpn_down) \*/", re.M)


def _read_acct() -> dict:
    """Byte counters from the XRAY_ACCT chain.

    This is how the VPN/direct split is measured. Interface counters cannot do
    it: proxied and direct traffic both leave via the WAN, and tun0 carries only
    sing-box's own SOCKS inbound (measured at ~23 KB against 1.7 MB on the WAN
    over the same 10s). xray's stats API is off limits after the Jun-04 FD leak.
    """
    try:
        r = subprocess.run(["iptables", "-t", "mangle", "-nvxL", "XRAY_ACCT"],
                           capture_output=True, text=True, timeout=5)
        return {m.group(2): int(m.group(1)) for m in _ACCT_RE.finditer(r.stdout)}
    except Exception:
        return {}


def _cpu_totals() -> tuple:
    """Aggregate (busy, total) jiffies from /proc/stat.

    The sampler needs its own CPU reading: get_system_info() reports the delta
    since its previous call, and the once-a-second SSE stream keeps resetting
    that, leaving the minute sampler a few milliseconds of data and a reading
    of 0%.
    """
    try:
        parts = Path("/proc/stat").read_text().split("\n")[0].split()[1:]
        v = [int(x) for x in parts]
        total = sum(v)
        return total - (v[3] + (v[4] if len(v) > 4 else 0)), total
    except Exception:
        return 0, 0


def _iface_bytes(iface: str) -> int:
    total = 0
    for d in ("rx_bytes", "tx_bytes"):
        try:
            total += int(Path(f"/sys/class/net/{iface}/statistics/{d}").read_text())
        except Exception:
            pass
    return total


async def _metrics_loop() -> None:
    """Sample CPU, memory and the traffic split once a minute.

    Keeps its own counter state instead of calling get_speeds(), whose deltas
    belong to the once-a-second SSE stream and would be corrupted by a second
    reader.
    """
    await _idle(45)
    prev = None
    while True:
        try:
            now = time.time()
            acct = _read_acct()
            vpn = acct.get("vpn_up", 0) + acct.get("vpn_down", 0)
            lan = _iface_bytes(_get_lan_if())
            busy, ctot = _cpu_totals()
            if prev and now > prev[0] and vpn >= prev[1] and lan >= prev[2]:
                dt = now - prev[0]
                dtot = ctot - prev[4]
                cpu = max(0.0, min(100.0, (busy - prev[3]) / dtot * 100)) if dtot > 0 else 0.0
                m = (get_system_info().get("mem") or {})
                mem = (m.get("used", 0) / m["total"] * 100) if m.get("total") else 0.0
                await asyncio.get_event_loop().run_in_executor(
                    None, _db.record_metric, int(now), cpu, mem,
                    (vpn - prev[1]) / dt, (lan - prev[2]) / dt)
            prev = (now, vpn, lan, busy, ctot)
        except Exception:
            pass
        await _idle(60)


@app.get("/api/metrics")
async def api_metrics(res: str = "m1", u: str = Depends(auth_dep)):
    """History for the resource charts. `direct` is derived, never stored:
    it is whatever crossed the LAN side but did not enter the tunnel."""
    out = []
    for r in _db.get_metrics(res):
        tot, vpn = r.get("tot_bps") or 0.0, r.get("vpn_bps") or 0.0
        out.append({"ts": r["ts"], "cpu": r.get("cpu") or 0.0,
                    "mem": r.get("mem") or 0.0, "vpn": vpn,
                    "direct": max(0.0, tot - vpn)})
    return {"res": res, "samples": out}


# ── SSE Streams ────────────────────────────────────────────────────────────────
_shutting_down = asyncio.Event()


@app.on_event("shutdown")
async def _signal_shutdown() -> None:
    # Fallback only. uvicorn runs lifespan shutdown *after* it has already
    # waited for open connections, so by the time this fires the graceful
    # timeout is spent. _install_stop_hook() is what actually unblocks things.
    _shutting_down.set()


def _install_stop_hook() -> None:
    """Set the shutdown flag the moment SIGTERM/SIGINT arrives.

    uvicorn waits for in-flight responses before running lifespan shutdown, and
    the dashboard's SSE streams never end on their own, so every restart burned
    the full timeout and ended in SIGKILL. Chain onto uvicorn's own handler
    rather than replacing it, so its shutdown sequence still runs.
    """
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        prev = signal.getsignal(sig)

        def handler(signum, frame, _prev=prev):
            loop.call_soon_threadsafe(_shutting_down.set)
            if callable(_prev):
                _prev(signum, frame)

        signal.signal(sig, handler)


_STOP = object()   # shutdown began
_IDLE = object()   # no output within the timeout


async def _read_or_stop(proc, seconds: float):
    """Read one line from `proc`, racing it against shutdown.

    A bare wait_for() on readline() cannot be interrupted, which would keep a
    log stream (and the shutdown) alive for the full timeout. Returns _STOP if
    shutdown began, _IDLE on timeout, otherwise the line.
    """
    line_f = asyncio.ensure_future(proc.stdout.readline())
    stop_f = asyncio.ensure_future(_shutting_down.wait())
    try:
        done, pending = await asyncio.wait(
            {line_f, stop_f}, timeout=seconds,
            return_when=asyncio.FIRST_COMPLETED)
    finally:
        for t in (line_f, stop_f):
            if not t.done():
                t.cancel()
    if stop_f in done:
        return _STOP
    if line_f in done:
        return line_f.result()
    return _IDLE


async def _idle(seconds: float) -> None:
    """Sleep inside a background loop, ending the task once shutdown starts.

    A plain asyncio.sleep() leaves the task alive for its full duration (one of
    these waits an hour), which uvicorn reports as "Cancel N running task(s)"
    and which held every restart open until the shutdown timeout expired.
    """
    if await _sse_wait(seconds):
        raise asyncio.CancelledError


async def _sse_wait(seconds: float) -> bool:
    """Pause between SSE frames, waking immediately once shutdown begins.

    Returns True when the stream should stop. The dashboard keeps these streams
    open indefinitely, so without a way out uvicorn's graceful shutdown waits
    out its whole timeout and systemd SIGKILLs the service on every restart.
    """
    try:
        await asyncio.wait_for(_shutting_down.wait(), timeout=seconds)
        return True
    except asyncio.TimeoutError:
        return False


@app.get("/api/speed-stream")
async def speed_stream(u: str = Depends(auth_dep)):
    async def gen():
        while not _shutting_down.is_set():
            yield f"data: {json.dumps(get_speeds())}\n\n"
            if await _sse_wait(1):
                break
    return StreamingResponse(gen(), media_type="text/event-stream",
                             headers={"Cache-Control":"no-cache","X-Accel-Buffering":"no"})

@app.get("/api/sysinfo")
async def sysinfo_snapshot(u: str = Depends(auth_dep)):
    info = get_system_info(); info["net"] = get_speeds(); return info

@app.get("/api/sysinfo-stream")
async def sysinfo_stream(u: str = Depends(auth_dep)):
    async def gen():
        while not _shutting_down.is_set():
            info = get_system_info(); info["net"] = get_speeds()
            yield f"data: {json.dumps(info)}\n\n"
            if await _sse_wait(1):
                break
    return StreamingResponse(gen(), media_type="text/event-stream",
                             headers={"Cache-Control":"no-cache","X-Accel-Buffering":"no"})

# ── Key-based egresses ────────────────────────────────────────────────────────
# A key (ss://, vless://, vmess://, trojan://) is an egress like the others:
# added here, switched on and ordered in the ladder (PUT /api/egresses). The
# key itself never goes back to the page -- it carries the password.
def _key_facts(k: dict) -> dict:
    try:
        _, info = parse_key(k.get("key", ""))
        return {"protocol": info["protocol"], "server": info["server"], "port": info["port"]}
    except Exception:
        return {"protocol": _eg.key_protocol(k.get("key", "")) or "?", "server": None, "port": None,
                "error": "Ключ не разбирается"}


def _clean_key(key: str) -> str:
    key = (key or "").strip()
    if not _eg.key_protocol(key):
        raise HTTPException(400, "Нужен ключ ss://, vless://, vmess:// или trojan://")
    if len(key) > 8000:
        raise HTTPException(400, "Слишком длинный ключ")
    try:
        parse_key(key)
    except Exception:
        raise HTTPException(400, "Ключ не разбирается: проверьте, что он скопирован целиком")
    return key


def _clean_key_name(name: Optional[str], key: str) -> str:
    name = re.sub(r"\s+", " ", (name or "").strip())[:48]
    if name:
        return name
    try:
        return (parse_key(key)[1].get("name") or "").strip()[:48] or _eg.key_protocol(key)
    except Exception:
        return _eg.key_protocol(key) or "Ключ"


class KeyEgressReq(BaseModel):
    key: Optional[str] = None
    name: Optional[str] = None


@app.post("/api/egresses/keys")
async def add_key_egress(req: KeyEgressReq, u: str = Depends(auth_dep)):
    """
    Add a key as a new egress, switched on, last in the order: a reserve
    until moved up -- or the primary, when it is the only way out there is.
    xray restarts to open the key's port, so the house blinks for a second.
    """
    key = _clean_key(req.key)
    s = load_settings(); old_s = copy.deepcopy(s)
    if any(k.get("key") == key for k in _eg.key_servers(s)):
        raise HTTPException(400, "Этот ключ уже добавлен")
    if len(_eg.key_servers(s)) >= 50:
        raise HTTPException(400, "Ключей слишком много")
    sid = _uuid_mod.uuid4().hex[:8]
    s.setdefault("vpn_servers", []).append({
        "id": sid, "name": _clean_key_name(req.name, key), "key": key, "enabled": True,
        "socks_port": _eg.free_key_port(s), "updated": int(time.time())})
    s["egress_order"] = _eg.order(s)
    save_settings(s)
    ok, err = apply_config(s, "egress_key_add", _pre_settings=old_s)
    return {"ok": ok, "error": err or None, "id": _eg.KEY_PREFIX + sid, "active": _eg.active(s)}


@app.put("/api/egresses/{ident}/key")
async def update_key_egress(ident: str, req: KeyEgressReq, u: str = Depends(auth_dep)):
    """Rename a key egress, or replace its key (the previous one is kept)."""
    s = load_settings(); old_s = copy.deepcopy(s)
    k = _eg.key_server(s, ident)
    if not k:
        raise HTTPException(404, "Нет такого выхода")
    restart = False
    if req.key is not None and req.key.strip() != k.get("key"):
        key = _clean_key(req.key)
        if any(o.get("key") == key for o in _eg.key_servers(s) if o is not k):
            raise HTTPException(400, "Этот ключ уже добавлен")
        k["prev_key"], k["key"], k["updated"] = k.get("key"), key, int(time.time())
        restart = True
    if req.name is not None:
        k["name"] = _clean_key_name(req.name, k["key"])
    save_settings(s)
    if not restart:
        return {"ok": True, "restarted": False, "label": k["name"]}
    ok, err = apply_config(s, "egress_key_change", _pre_settings=old_s)
    return {"ok": ok, "error": err or None, "restarted": True, "label": k["name"]}


@app.delete("/api/egresses/{ident}")
async def delete_key_egress(ident: str, u: str = Depends(auth_dep)):
    """
    Remove a key egress. Rules pinned to it go through the tunnel instead,
    and the last way out cannot be removed -- the house would go direct.
    """
    s = load_settings(); old_s = copy.deepcopy(s)
    k = _eg.key_server(s, ident)
    if not k:
        raise HTTPException(404, "Удалить можно только выход по ключу")
    was_active = _eg.active(s) == ident
    s["vpn_servers"] = [x for x in _eg.key_servers(s) if x is not k]
    if not _eg.candidates(s) and _eg.candidates(old_s):
        raise HTTPException(400, "Нельзя удалить последний выход: весь трафик пошёл бы напрямую")
    unpinned = _eg.unpin(s, ident)
    s["egress_order"] = [e for e in (s.get("egress_order") or []) if e != ident]
    if s.get("egress_active") == ident:
        s["egress_active"] = None
    save_settings(s)
    ok, err = apply_config(s, "egress_key_delete", _pre_settings=old_s)
    return {"ok": ok, "error": err or None, "unpinned": unpinned, "was_active": was_active,
            "active": _eg.active(s)}

# ── Profile ────────────────────────────────────────────────────────────────────
@app.post("/api/profile")
async def set_profile(req: ProfileReq, u: str = Depends(auth_dep)):
    s = load_settings()
    if req.profile not in _profiles.ids(s):
        raise HTTPException(400, "Invalid profile")
    import copy
    old_s = copy.deepcopy(s)
    s["profile"] = req.profile
    ok, err = apply_config(s, "profile_change", _pre_settings=old_s)
    save_settings(s if ok else old_s)
    return {"ok": ok, "error": err or None}

@app.post("/api/aaplimg-vpn")
async def set_aaplimg_vpn(req: AaplimgReq, u: str = Depends(auth_dep)):
    import profile_api
    old = load_settings()
    ident = old.get("profile", "all_except_ru")
    new = _profiles.update(old, ident, {"apple_vpn": req.enabled})
    return profile_api.persist(__import__(__name__), old, new, ident, "aaplimg_toggle")

@app.post("/api/realtime-direct")
async def set_realtime_direct(req: AaplimgReq, u: str = Depends(auth_dep)):
    """Whether conferencing media bypasses the tunnel. On by default."""
    import profile_api
    old = load_settings()
    ident = old.get("profile", "all_except_ru")
    new = _profiles.update(old, ident, {"realtime_direct": req.enabled})
    return profile_api.persist(__import__(__name__), old, new, ident, "realtime_direct_toggle")

# ── Custom Rules ───────────────────────────────────────────────────────────────
@app.get("/api/custom-rules")
async def get_custom_rules(u: str = Depends(auth_dep)):
    return load_settings().get("custom_rules", {"always_direct":[],"always_vpn":[]})

@app.put("/api/custom-rules")
async def set_custom_rules(req: CustomRulesReq, u: str = Depends(auth_dep)):
    normalised = {"always_direct": _norm_rules(req.always_direct),
                  "always_vpn":    _norm_rules(req.always_vpn)}
    errors = []
    for lst, items in normalised.items():
        for item in items:
            # A rule is validated whether or not it is switched on. Storing a
            # malformed rule that only breaks when somebody enables it months
            # later is how a form turns into a trap.
            ok, msg = validate_custom_rule(item["rule"])
            if not ok: errors.append(f"[{lst}] {msg}")
    if errors: raise HTTPException(400, "; ".join(errors))
    s = load_settings(); old_s = dict(s)
    s["custom_rules"] = normalised
    save_settings(s)
    ok, err = apply_config(s, "custom_rules_change", _pre_settings=old_s)
    return {"ok": ok, "error": err or None}

# ── What measurement found ─────────────────────────────────────────────────────
# In front of the household rather than silently in the datapath: a feature that
# moves traffic into a tunnel on its own has to show what it decided and why,
# and be switchable off one domain at a time.

@app.get("/api/discovered")
async def get_discovered(u: str = Depends(auth_dep)):
    s = load_settings()
    rows = sorted(s.get("discovered", []),
                  key=lambda r: (not r.get("routed"), r.get("domain", "")))
    task = next((t for t in s.get("scheduler_tasks", [])
                 if t.get("type") == "block_probe"), None)
    return {"rows": rows,
            # Names and addresses both: an address routed on the evidence of a
            # probe or of live traffic is in the tunnel just the same, and a
            # count of names alone read "5" with six entries routed.
            "routed": len(_bp.routed(s.get("discovered", []))),
            "probe": s.get("probe", {}),
            "schedule": (task or {}).get("schedule"),
            "last_run": (task or {}).get("last_run_ts")}


@app.post("/api/discovered/{domain}/toggle")
async def toggle_discovered(domain: str, u: str = Depends(auth_dep)):
    s = load_settings(); old = dict(s)
    row = next((r for r in s.get("discovered", []) if r.get("domain") == domain), None)
    if not row: raise HTTPException(404, "Domain not found")
    row["enabled"] = not row.get("enabled", True)
    save_settings(s)
    # Only reapply when this domain was actually routing something; switching a
    # domain nobody routes must not restart the datapath.
    if row.get("routed"):
        ok, err = apply_config(s, "discovered_toggle", _pre_settings=old)
        return {"ok": ok, "error": err or None, "enabled": row["enabled"]}
    return {"ok": True, "error": None, "enabled": row["enabled"]}


@app.delete("/api/discovered/{domain}")
async def forget_discovered(domain: str, u: str = Depends(auth_dep)):
    s = load_settings(); old = dict(s)
    rows = s.get("discovered", [])
    row = next((r for r in rows if r.get("domain") == domain), None)
    if not row: raise HTTPException(404, "Domain not found")
    s["discovered"] = [r for r in rows if r.get("domain") != domain]
    save_settings(s)
    if row.get("routed") and row.get("enabled", True):
        ok, err = apply_config(s, "discovered_forget", _pre_settings=old)
        return {"ok": ok, "error": err or None}
    return {"ok": True, "error": None}


@app.post("/api/discovered/run")
async def run_discovered_probe(u: str = Depends(auth_dep)):
    result, detail = await _ft.run_scheduled_task({"type": "block_probe"},
                                                  load_settings())
    return {"ok": result == "ok", "detail": detail}


# ── Route Test ─────────────────────────────────────────────────────────────────
@app.post("/api/route-test")
async def api_route_test(req: RouteTestReq, u: str = Depends(auth_dep)):
    target = req.target.strip()
    if not target or len(target) > 253: raise HTTPException(400, "invalid target")
    s = load_settings()
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(None, route_test, target, s)

# ── Devices ────────────────────────────────────────────────────────────────────
@app.get("/api/devices")
async def get_devices(u: str = Depends(auth_dep)):
    s = load_settings()
    return {"devices": get_devices_merged(s)}

@app.post("/api/devices/{key:path}/name")
async def set_device_name(key: str, req: DeviceNameReq, u: str = Depends(auth_dep)):
    s = load_settings()
    s.setdefault("devices", {})
    name = req.name.strip()[:64]
    s["devices"].setdefault(key, {"policy": "inherit", "ips": []})
    if name: s["devices"][key]["name"] = name
    else:    s["devices"][key].pop("name", None)
    save_settings(s)
    return {"ok": True}

@app.post("/api/devices/{key:path}/policy")
async def set_device_policy(key: str, req: DevicePolicyReq, u: str = Depends(auth_dep)):
    if req.policy not in (*DEVICE_POLICIES, *_profiles.ids(load_settings())):
        raise HTTPException(400, f"Invalid policy. Must be one of: {DEVICE_POLICIES}")
    s = load_settings(); old_s = dict(s)
    s.setdefault("devices", {})
    s["devices"].setdefault(key, {"name": "", "ips": []})
    s["devices"][key]["policy"] = req.policy
    # Update cached IPs from current ARP
    arp = get_arp_table()
    for entry in arp:
        arp_key = entry["mac"] if entry["mac"] else f"ip:{entry['ips'][0]}"
        if arp_key == key:
            s["devices"][key]["ips"] = entry["ips"]
            break
    save_settings(s)
    ok, err = apply_config(s, "device_policy_change", _pre_settings=old_s)
    return {"ok": ok, "error": err or None}

@app.delete("/api/devices/{key:path}")
async def delete_device(key: str, u: str = Depends(auth_dep)):
    s = load_settings(); old_s = dict(s)
    s.get("devices", {}).pop(key, None)
    save_settings(s)
    ok, err = apply_config(s, "device_delete", _pre_settings=old_s)
    return {"ok": ok, "error": err or None}

# ── DNS ────────────────────────────────────────────────────────────────────────
@app.get("/api/dns")
async def get_dns(u: str = Depends(auth_dep)):
    s = load_settings()
    return s.get("dns", DEFAULT_SETTINGS["dns"])

@app.put("/api/dns")
async def set_dns(req: DNSSettingsReq, u: str = Depends(auth_dep)):
    dns = {"upstream": req.upstream, "upstream_ru": req.upstream_ru,
           "cache_size": req.cache_size, "local_records": req.local_records}
    errors = validate_dns_settings(dns)
    if errors: raise HTTPException(400, "; ".join(errors))
    s = load_settings()
    s["dns"] = dns; save_settings(s)
    ok, err = apply_dns_config(dns, s)
    return {"ok": ok, "error": err or None}

@app.get("/api/dns/probe")
async def dns_probe(u: str = Depends(auth_dep)):
    """
    Every resolver in the chain, asked a question it cannot have cached.

    Probed in parallel because a page that takes eight seconds to load is a
    page nobody opens during an outage, which is the only time it matters.
    """
    s = load_settings()
    iface = _net_conf().get("WAN_IF", "")
    lan = _get_lan_ip()
    inv = _dns.inventory(s, iface, lan_ip=lan)
    loop = asyncio.get_event_loop()

    def probe_all():
        with ThreadPoolExecutor(max_workers=10) as pool:
            return list(pool.map(
                lambda row: {**row, **_dns.probe(row["server"], timeout=2.5)}, inv))

    rows = await loop.run_in_executor(None, probe_all)
    answering = [r for r in rows if r.get("answering")]
    redirect = _dns.parse_redirect(
        _np._run("iptables", "-t", "nat", "-L", "PREROUTING", "-v", "-n", "-x"))
    return {"resolvers": rows,
            "chain": _dns.describe_chain(s, lan_ip=lan),
            "redirect": redirect,
            "lease_resolvers": _dns.lease_resolvers(iface),
            "answering": len(answering), "total": len(rows)}

class DnsResolveReq(BaseModel):
    name: str
    via:  Optional[str] = None

@app.post("/api/dns/resolve")
async def dns_resolve(req: DnsResolveReq, u: str = Depends(auth_dep)):
    """
    Resolve one name through one resolver and say which one answered.

    The old test used getaddrinfo, which asks whatever the gateway's own libc is
    configured to ask and never says who that was -- so a working answer proved
    nothing about the path the household's devices take.
    """
    name = (req.name or "").strip().rstrip(".")
    if not name or not re.match(r"^[a-zA-Z0-9.\-]+$", name) or len(name) > 253:
        raise HTTPException(400, "Invalid name")
    via = (req.via or "").strip()
    if via and not re.match(r"^[0-9a-fA-F.:]+(#\d+)?$", via):
        raise HTTPException(400, "Invalid resolver")
    if not via:
        via = "%s#53" % (_get_lan_ip() or "127.0.0.1")
    loop = asyncio.get_event_loop()
    r = await loop.run_in_executor(
        None, lambda: _dns.probe(via, name=name, timeout=4.0))
    return {"name": name, "via": via, **r}

class DnsLeaseReq(BaseModel):
    target: str = "ru"      # "ru" — для .ru и .local, "general" — для всего

@app.post("/api/dns/use-lease-resolvers")
async def dns_use_lease(req: DnsLeaseReq, u: str = Depends(auth_dep)):
    """
    Adopt the resolvers the provider handed out with the lease.

    They are the only name service on this box that does not depend on the
    tunnel, and the tunnel cannot come up until a name resolves -- during the
    outage they answered the whole time and nothing offered them. Adopting them
    for everything means the provider sees every query, so that is a separate,
    deliberate choice from using them for .ru only.
    """
    if req.target not in ("ru", "general"):
        raise HTTPException(400, "target must be 'ru' or 'general'")
    iface = _net_conf().get("WAN_IF", "")
    found = _dns.lease_resolvers(iface)
    if not found:
        raise HTTPException(400, "В аренде нет резолверов")
    s = load_settings(); old_s = dict(s)
    dns = dict(s.get("dns", DEFAULT_SETTINGS["dns"]))
    key = "upstream_ru" if req.target == "ru" else "upstream"
    merged = list(dns.get(key, []))
    for ip in found:
        if ip not in merged:
            merged.append(ip)
    dns[key] = merged
    errors = validate_dns_settings(dns)
    if errors:
        raise HTTPException(400, "; ".join(errors))
    s["dns"] = dns; save_settings(s)
    ok, err = apply_dns_config(dns, s)
    return {"ok": ok, "error": err or None, "added": found, "field": key}

@app.get("/api/dns/status")
async def dns_status(u: str = Depends(auth_dep)):
    return get_dns_status()

@app.post("/api/dns/test")
async def dns_test(req: RouteTestReq, u: str = Depends(auth_dep)):
    domain = req.target.strip()
    if not domain or not re.match(r'^[a-zA-Z0-9.\-]+$', domain):
        raise HTTPException(400, "Invalid domain")
    start = time.time()
    try:
        results = socket.getaddrinfo(domain, None)
        ips = list({r[4][0] for r in results})[:10]
        elapsed_ms = int((time.time() - start) * 1000)
        s = load_settings()
        rt = route_test(ips[0] if ips else domain, s)
        return {"domain": domain, "ips": ips, "elapsed_ms": elapsed_ms,
                "route": rt.get("outbound"), "matched_rule": rt.get("matched_rule"),
                "error": None}
    except socket.gaierror as e:
        return {"domain": domain, "ips": [], "elapsed_ms": int((time.time()-start)*1000),
                "route": None, "matched_rule": None, "error": str(e)}

# ── Explain Connection ─────────────────────────────────────────────────────────
@app.post("/api/explain-connection")
async def api_explain(req: ExplainReq, u: str = Depends(auth_dep)):
    s = load_settings()
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(
        None, explain_connection,
        req.src_ip, req.dst, req.dst_port, req.proto, req.outbound, s)

# ── Snapshots ──────────────────────────────────────────────────────────────────
@app.get("/api/snapshots")
async def get_snapshots(u: str = Depends(auth_dep)):
    return {"snapshots": list_snapshots()}

@app.post("/api/snapshots/restore/{snap_id}")
async def api_restore_snapshot(snap_id: str, u: str = Depends(auth_dep)):
    if not re.match(r'^\d{8}_\d{6}$', snap_id):
        raise HTTPException(400, "Invalid snapshot id")
    ok, msg = restore_snapshot(snap_id)
    return {"ok": ok, "message": msg}

@app.delete("/api/snapshots/{snap_id}")
async def delete_snapshot(snap_id: str, u: str = Depends(auth_dep)):
    if not re.match(r'^\d{8}_\d{6}$', snap_id):
        raise HTTPException(400, "Invalid snapshot id")
    p = _snap_path(snap_id)
    if not p.exists(): raise HTTPException(404, "Snapshot not found")
    p.unlink(); return {"ok": True}

# ── Attention: things a person should see ─────────────────────────────────────
_attention_alerted: set = set()

def _read_attention() -> list[dict]:
    try:
        items = json.loads((LOGS / "attention.json").read_text())
    except (OSError, ValueError):
        return []
    return [i for i in items if isinstance(i, dict)] if isinstance(items, list) else []

def _active_attention() -> list[dict]:
    """
    What is wrong right now, as sentences rather than log lines.

    The health monitor and the watchdog write here; this reads. During the
    outage the same information existed only as `egress dead` repeated into a
    file nobody had been given a reason to open.
    """
    active = [i for i in _read_attention() if not i.get("cleared")]
    # New concerns also go wherever the operator asked to be told.
    for i in active:
        key = "%s|%s" % (i.get("kind"), i.get("first_seen"))
        if key not in _attention_alerted:
            _attention_alerted.add(key)
            fire_alert("attention", "%s — %s" % (i.get("text", ""), i.get("detail", "")))
    return sorted(active, key=lambda i: i.get("first_seen", 0))

@app.get("/api/health/diagnosis")
async def health_diagnosis(u: str = Depends(auth_dep)):
    """
    The ladder as the monitor last walked it: which precondition is unmet, whose
    problem it is, and what below it was therefore not even checked.
    """
    try:
        d = json.loads((LOGS / "diagnosis.json").read_text())
    except (OSError, ValueError):
        d = None
    return {"diagnosis": d, "attention": _active_attention()}

@app.get("/api/provider")
async def provider_profile(u: str = Depends(auth_dep)):
    """
    Who the provider appears to be, and whether the assumptions this gateway
    makes about them still hold.
    """
    try:
        d = json.loads((LOGS / "provider.json").read_text())
    except (OSError, ValueError):
        d = None
    return {"provider": d}

@app.post("/api/attention/clear")
async def attention_clear(u: str = Depends(auth_dep)):
    """Acknowledge everything currently raised. The monitor raises it again on
    its next cycle if it is still true, so this dismisses noise, not evidence."""
    items = _read_attention()
    now = int(time.time())
    for i in items:
        if not i.get("cleared"):
            i["cleared"] = True
            i["cleared_at"] = now
            i["cleared_by"] = "operator"
    try:
        (LOGS / "attention.json").write_text(json.dumps(items, ensure_ascii=False))
    except OSError as e:
        raise HTTPException(500, str(e))
    return {"ok": True, "cleared": len(items)}

# ── Inbound access ─────────────────────────────────────────────────────────────
INBOUND_CONF = CFG_DIR / "inbound.conf"

def _gateway_addresses() -> set[str]:
    out = set()
    r = subprocess.run(["ip", "-4", "-o", "addr", "show"],
                       capture_output=True, text=True)
    for m in re.finditer(r"inet (\d+\.\d+\.\d+\.\d+)/", r.stdout):
        out.add(m.group(1))
    return out

def _wan_cidr() -> Optional[str]:
    wan = _net_conf().get("WAN_IF", "")
    if not wan:
        return None
    r = subprocess.run(["ip", "-4", "-o", "addr", "show", wan],
                       capture_output=True, text=True)
    m = re.search(r"inet (\d+\.\d+\.\d+\.\d+/\d+)", r.stdout)
    return m.group(1) if m else None

def _lan_cidr() -> Optional[str]:
    lan = _net_conf().get("LAN_IF", "")
    if not lan:
        return None
    r = subprocess.run(["ip", "-4", "-o", "addr", "show", lan],
                       capture_output=True, text=True)
    m = re.search(r"inet (\d+\.\d+\.\d+\.\d+/\d+)", r.stdout)
    return m.group(1) if m else None

class InboundRule(BaseModel):
    id:       Optional[str] = None
    name:     str = ""
    proto:    str
    wan_port: int
    to_ip:    str
    to_port:  int
    enabled:  bool = True

class InboundReq(BaseModel):
    rules: list[InboundRule]

@app.get("/api/inbound")
async def inbound_get(u: str = Depends(auth_dep)):
    """
    What the household deliberately exposes -- and first, whether exposing
    anything can work here at all.
    """
    s = load_settings()
    wan = _wan_cidr()
    return {"rules": s.get("inbound", []),
            "reachability": _in.reachability(wan),
            "wan_cidr": wan, "lan_cidr": _lan_cidr(),
            "topology": _net_conf().get("TOPOLOGY", "loop")}

@app.get("/api/inbound/listeners")
async def inbound_listeners(u: str = Depends(auth_dep)):
    """Everything accepting connections on this box, and who can reach it."""
    out = subprocess.run(["ss", "-tulnpH"], capture_output=True, text=True).stdout
    wan = _wan_cidr()
    return _in.parse_listeners(
        out, _gateway_addresses(), lan_ip=_get_lan_ip(),
        wan_ip=wan.split("/")[0] if wan else None)

@app.put("/api/inbound")
async def inbound_put(req: InboundReq, u: str = Depends(auth_dep)):
    """
    Replace the list wholesale, after checking every rule in it.

    Whole-list replacement rather than add/remove endpoints: the list IS the
    audit, and "what is open" has to be answerable by reading one thing.
    """
    if _net_conf().get("TOPOLOGY", "loop") != "inline":
        raise HTTPException(400, "Проброс портов имеет смысл только в режиме "
                                 "inline: иначе граница сети — не шлюз, а роутер.")
    rules = [r.model_dump() if hasattr(r, "model_dump") else r.dict()
             for r in req.rules]
    lan, gws = _lan_cidr(), _gateway_addresses()
    for i, r in enumerate(rules):
        r["id"] = r.get("id") or _uuid_mod.uuid4().hex[:8]
        errs = _in.validate_rule(r, lan, gws, rules)
        if errs:
            raise HTTPException(400, "Правило %d: %s" % (i + 1, "; ".join(errs)))
    s = load_settings(); old_s = dict(s)
    s["inbound"] = rules
    save_settings(s)
    try:
        INBOUND_CONF.write_text(_in.render_conf(rules))
    except OSError as e:
        raise HTTPException(500, str(e))
    ok, err = apply_config(s, "inbound_change", _pre_settings=old_s)
    return {"ok": ok, "error": err or None, "rules": rules,
            "opened": [_in.cost_sentence(r, _wan_cidr())
                       for r in rules if r.get("enabled", True)]}

# ── Network path ───────────────────────────────────────────────────────────────
@app.get("/api/path")
async def network_path(u: str = Depends(auth_dep)):
    """
    The chain end to end: link, address, lease, interception counters, egress.

    One request rather than five, because the value is in seeing them together.
    The outage that prompted this had a healthy link, a valid address, a running
    tunnel and no traffic, and only the combination said so.
    """
    conf = _net_conf()
    return _np.snapshot(conf.get("WAN_IF", ""), conf.get("LAN_IF") or None,
                        egress=_egress_counter(load_settings()))

@app.get("/api/path/to")
async def network_path_to(target: str, u: str = Depends(auth_dep)):
    """
    Where one destination actually goes, at all three layers that decide.

    Netfilter picks a packet up or lets it past; the kernel then picks a table;
    xray then picks an outbound. Reading any one of those alone is how three
    people in a row concluded the wrong thing during the last outage.
    """
    target = (target or "").strip()
    if not target or not re.match(r"^[a-zA-Z0-9.:\-]+$", target):
        raise HTTPException(400, "Invalid target")
    s = load_settings()
    verdict = route_test(target, s)
    dests = verdict.get("resolved_ips") or ([target] if verdict.get("target_type")
                                            in ("ip", "cidr") else [])
    # Prefer IPv4 for the kernel lookup. A name that resolves to both usually
    # lists v6 first, and this gateway has no v6 route -- so asking about the v6
    # address produced an empty answer and looked like a broken page.
    probe = next((d for d in dests if ":" not in d), dests[0] if dests else None)
    kernel = _np.where_does_it_go(probe) if probe else {}
    intercept = _np.interception_verdict(
        probe, _np._run("iptables", "-t", "mangle", "-L", "XRAY_PREROUTING",
                        "-v", "-n", "-x")) if probe else {}
    return {"target": target, "xray": verdict, "kernel": kernel,
            "interception": intercept, "resolved": dests, "probed": probe,
            "ipv6_only": bool(dests) and probe is not None and ":" in probe}

# ── Alerts ─────────────────────────────────────────────────────────────────────
@app.get("/api/alerts/config")
async def get_alerts_config(u: str = Depends(auth_dep)):
    s = load_settings()
    cfg = dict(s.get("alerts", DEFAULT_SETTINGS["alerts"]))
    # Mask webhook URL
    url = cfg.get("webhook_url","")
    if url:
        cfg["webhook_url_masked"] = url[:20] + "***" if len(url) > 20 else "***"
        cfg["webhook_url"] = ""  # never return full URL
    return cfg

@app.put("/api/alerts/config")
async def set_alerts_config(req: AlertsConfigReq, u: str = Depends(auth_dep)):
    if req.cooldown_min < 1 or req.cooldown_min > 1440:
        raise HTTPException(400, "cooldown_min must be 1–1440")
    valid_events = {"vpn_down","config_rollback","geo_update_failed","disk_high",
                    "all_vpn_unavailable","login_failed","failover_executed","dns_upstream_unhealthy"}
    bad = [e for e in req.events if e not in valid_events]
    if bad: raise HTTPException(400, f"Unknown events: {bad}")
    s = load_settings()
    # Only update webhook_url if non-empty (empty = keep existing)
    existing_url = s.get("alerts", {}).get("webhook_url", "")
    s["alerts"] = {
        "enabled":      req.enabled,
        "webhook_url":  req.webhook_url if req.webhook_url else existing_url,
        "events":       req.events,
        "cooldown_min": req.cooldown_min,
    }
    save_settings(s); return {"ok": True}

@app.post("/api/alerts/test")
async def test_alert(u: str = Depends(auth_dep)):
    s = load_settings()
    url = s.get("alerts", {}).get("webhook_url","")
    if not url: raise HTTPException(400, "No webhook URL configured")
    # Force-send test regardless of cooldown
    old_last = _alert_last_sent.get("_test", 0)
    _alert_last_sent["_test"] = 0
    original_enabled = s["alerts"].get("enabled", False)
    s["alerts"]["enabled"] = True
    s["alerts"]["events"].append("_test") if "_test" not in s["alerts"]["events"] else None
    fire_alert("_test", "Test alert from shunt")
    # Restore
    s["alerts"]["enabled"] = original_enabled
    return {"ok": True, "message": "Test alert sent"}

@app.get("/api/alerts/log")
async def get_alert_log(u: str = Depends(auth_dep)):
    return {"events": list(reversed(_alert_log[-50:]))}

# ── Geo Update ─────────────────────────────────────────────────────────────────
@app.post("/api/geo-update")
async def geo_update(u: str = Depends(auth_dep)):
    global _geoip_ru_nets, _geosite_sets
    try:
        r = await asyncio.to_thread(subprocess.run, [str(SCRIPT / "update-geo.sh")],
                           capture_output=True, text=True, timeout=1800)
        if r.returncode == 0:
            s = load_settings(); s["geo_updated"] = datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC")
            save_settings(s)
            _geoip_ru_nets = None; _geosite_sets = {}
            if "UNCHANGED:" not in r.stdout:
                subprocess.run(["systemctl", "restart", "shunt"])
            return {"ok": True, "output": r.stdout[-500:]}
        fire_alert("geo_update_failed", r.stderr[-200:])
        return {"ok": False, "error": r.stderr[-500:]}
    except subprocess.TimeoutExpired:
        fire_alert("geo_update_failed", "Timeout")
        return {"ok": False, "error": "Timeout"}

@app.get("/api/geo-info")
async def geo_info(u: str = Depends(auth_dep)):
    s = load_settings()
    def fsize(p: Path) -> str:
        try:
            b = p.stat().st_size
            return f"{b/1024/1024:.1f} MB" if b > 1024*1024 else f"{b//1024} KB"
        except Exception: return "—"
    try:
        metadata = json.loads((CFG_DIR / "geo-version.json").read_text())
    except (OSError, ValueError):
        metadata = {}
    return {"geo_updated": metadata.get("updated") or s.get("geo_updated"),
            "geo_version": metadata.get("tag"),
            "geoip_size": fsize(CFG_DIR/"geoip.dat"),
            "geosite_size": fsize(CFG_DIR/"geosite.dat")}

# ── Logs ───────────────────────────────────────────────────────────────────────
@app.get("/api/logs")
async def logs_snapshot(n: int = 300, u: str = Depends(auth_dep)):
    r = subprocess.run(["journalctl", "-u", "shunt", "-n", str(min(n,1000)),
                        "--no-pager", "--output=short-iso"], capture_output=True, text=True)
    return {"logs": r.stdout}

@app.get("/api/logs/stream")
async def logs_stream(u: str = Depends(auth_dep)):
    async def gen():
        proc = await asyncio.create_subprocess_exec(
            "journalctl", "-u", "shunt", "-f", "-n", "50",
            "--no-pager", "--output=short-iso",
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
        try:
            while True:
                line = await _read_or_stop(proc, 25)
                if line is _STOP: break
                if line is _IDLE:
                    yield 'data: "--- heartbeat ---"\n\n'; break
                if not line: break
                yield f"data: {json.dumps(line.decode().rstrip())}\n\n"
        finally: proc.kill()
    return StreamingResponse(gen(), media_type="text/event-stream",
                             headers={"Cache-Control":"no-cache","X-Accel-Buffering":"no"})

@app.get("/api/connections")
async def get_connections(n: int = 500, u: str = Depends(auth_dep)):
    log_file = LOGS / "access.log"
    if not log_file.exists(): return {"connections":[],"note":"access.log not found"}
    r = subprocess.run(["tail","-n",str(min(n,2000)),str(log_file)],capture_output=True,text=True)
    conns = [c for line in r.stdout.strip().split("\n")
             if (c := parse_access_log_line(line))]
    return {"connections": list(reversed(conns))}

@app.get("/api/connections/stream")
async def connections_stream(u: str = Depends(auth_dep)):
    log_file = LOGS / "access.log"
    async def gen():
        proc = await asyncio.create_subprocess_exec(
            "tail","-f","-n","0",str(log_file),
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
        try:
            while True:
                line = await _read_or_stop(proc, 25)
                if line is _STOP: break
                if line is _IDLE:
                    yield "data: null\n\n"; break
                if not line: break
                c = parse_access_log_line(line.decode().rstrip())
                if c: yield f"data: {json.dumps(c)}\n\n"
        finally: proc.kill()
    return StreamingResponse(gen(), media_type="text/event-stream",
                             headers={"Cache-Control":"no-cache","X-Accel-Buffering":"no"})

# ── Config Export / Import ─────────────────────────────────────────────────────
@app.get("/api/settings/export")
async def export_settings(u: str = Depends(auth_dep)):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for fspath, arcname in _export_file_list():
            tar.add(str(fspath), arcname=arcname)
    buf.seek(0)
    ts = datetime.utcnow().strftime("%Y-%m-%d")
    return Response(buf.read(), media_type="application/gzip",
                    headers={"Content-Disposition":f"attachment; filename=shunt-backup-{ts}.tar.gz"})

@app.post("/api/settings/import")
async def import_settings(file: UploadFile = File(...), u: str = Depends(auth_dep)):
    data = await file.read()
    try:
        buf = io.BytesIO(data)
        with tarfile.open(fileobj=buf, mode="r:gz") as _t: pass
    except Exception: raise HTTPException(400, "Invalid tar.gz archive")
    buf.seek(0); restored: list[str] = []
    try:
        with tarfile.open(fileobj=buf, mode="r:gz") as tar:
            for member in tar.getmembers():
                dest = _import_dest(member.name)
                if dest is None: continue
                dest.parent.mkdir(parents=True, exist_ok=True)
                fobj = tar.extractfile(member)
                if fobj: dest.write_bytes(fobj.read()); restored.append(member.name.lstrip("./"))
    except Exception as e: raise HTTPException(500, f"Extraction failed: {e}")
    old_s = load_settings()
    s = load_settings()
    ok, err = apply_config(s, "settings_import", _pre_settings=old_s)
    if any(r.startswith("systemd/") for r in restored):
        subprocess.run(["systemctl","daemon-reload"],capture_output=True)
    if any(r.startswith("web/") for r in restored):
        subprocess.Popen(["systemctl","restart","shunt-web"])
    return {"ok": ok, "restored": restored, "error": err or None}

# ── Network interface switch ───────────────────────────────────────────────────
@app.get("/api/network/interfaces")
async def get_network_interfaces(u: str = Depends(auth_dep)):
    return {"interfaces": list_net_interfaces(), "active": _get_lan_if(),
            "switching": _netswitch_running()}

@app.post("/api/network/interface")
async def switch_network_interface(req: IfaceSwitchReq, u: str = Depends(auth_dep)):
    if _netswitch_running():
        raise HTTPException(409, "Переключение уже выполняется")
    ifaces = {i["name"]: i for i in list_net_interfaces()}
    tgt = ifaces.get(req.name)
    if not tgt:
        raise HTTPException(404, f"Интерфейс {req.name} не найден")
    if tgt["active"]:
        raise HTTPException(400, "Этот интерфейс уже активен")
    # No-link target is allowed: single-cable workflow — the switch script
    # waits up to 90s for carrier after the config is applied.
    NETSWITCH_STATUS.unlink(missing_ok=True)
    script = BASE / "scripts" / "switch_interface.py"
    r = subprocess.run(
        ["systemd-run", "--unit", "xray-netswitch", "--collect",
         "/usr/bin/python3", str(script), req.name],
        capture_output=True, text=True)
    if r.returncode != 0:
        raise HTTPException(500, f"Не удалось запустить переключение: {r.stderr.strip()}")
    fire_alert("iface_switch", f"LAN interface switch started: {_get_lan_if()} → {req.name}")
    return {"ok": True}

@app.get("/api/network/switch-status")
async def get_switch_status(u: str = Depends(auth_dep)):
    if not NETSWITCH_STATUS.exists():
        return {"stage": "idle"}
    try:
        return json.loads(NETSWITCH_STATUS.read_text())
    except Exception:
        return {"stage": "unknown"}

# ── Network topology (loop ↔ inline) ────────────────────────────────────────────
@app.get("/api/network/topology")
async def get_topology(u: str = Depends(auth_dep)):
    conf = _net_conf()
    topo = conf.get("TOPOLOGY", "loop")
    out = {"topology": topo, "lan_if": conf.get("LAN_IF", ""),
           "wan_if": conf.get("WAN_IF", ""), "switching": _topo_running(),
           "interfaces": list_net_interfaces()}
    if topo == "inline" and conf.get("WAN_IF"):
        out["wan"] = _wan_status(conf["WAN_IF"])
    # Suggest the downstream router's MAC for the inline WAN clone (ISP often
    # binds the lease to it). Resolve from the gateway's neighbour table.
    router_ip = conf.get("ROUTER_IP", "192.168.50.1")
    if topo == "inline":  # in inline ROUTER_IP is the gateway's own LAN ip
        router_ip = "192.168.50.1"
    try:
        r = subprocess.run(["ip", "neigh", "show", router_ip],
                           capture_output=True, text=True)
        m = re.search(r"lladdr ([0-9a-f:]{17})", r.stdout)
        out["router_mac"] = m.group(1) if m else ""
    except Exception:
        out["router_mac"] = ""
    return out

@app.post("/api/network/topology")
async def set_topology(req: TopologyReq, u: str = Depends(auth_dep)):
    if _topo_running() or _netswitch_running():
        raise HTTPException(409, "Сетевое переключение уже выполняется")
    if req.topology not in ("loop", "inline"):
        raise HTTPException(400, "topology должно быть loop или inline")
    # Inline switching via the web button is DISABLED by design. Loop and inline
    # need different physical cabling, and auto-revert to loop is impossible
    # after an inline cable-swap (no cable in a router LAN port to reach
    # 192.168.50.1) — every inline failure stranded the gateway. Inline can only
    # be done as a deliberate console reconfiguration, not a one-click action.
    if req.topology == "inline":
        raise HTTPException(409, "Переключение в inline из интерфейса отключено: схемы "
                                 "требуют разной коммутации кабелей, а автоматический "
                                 "возврат из inline в loop невозможен — при неудаче шлюз "
                                 "останется без сети. Inline настраивается вручную из "
                                 "консоли.")
    ifaces = {i["name"]: i for i in list_net_interfaces()}
    if not req.lan_if or req.lan_if not in ifaces:
        raise HTTPException(400, f"LAN-интерфейс {req.lan_if} не найден")

    conf = _net_conf()
    ns = ["9.9.9.9"]
    if req.topology == "inline":
        if not req.wan_if or req.wan_if not in ifaces:
            raise HTTPException(400, f"WAN-интерфейс {req.wan_if} не найден")
        if req.wan_if == req.lan_if:
            raise HTTPException(400, "WAN и LAN не могут быть одним интерфейсом")
        base = req.lan_subnet.rstrip(".")
        wan_mac = req.wan_mac.strip()
        if wan_mac and not re.fullmatch(r"([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}", wan_mac):
            raise HTTPException(400, f"Некорректный MAC: {wan_mac}")
        target = {"topology": "inline", "wan_if": req.wan_if, "wan_mode": "dhcp",
                  "lan_if": req.lan_if, "lan_ip": f"{base}.1", "lan_cidr": 24,
                  "dhcp_start": f"{base}.10", "dhcp_end": f"{base}.50",
                  "nameservers": ns}
        if wan_mac:
            target["wan_mac"] = wan_mac.lower()
    else:  # loop — restore to the router's LAN with the current/standard address
        lan_ip = _get_lan_ip() or "192.168.50.2"
        router = conf.get("ROUTER_IP", "192.168.50.1")
        target = {"topology": "loop", "lan_if": req.lan_if, "lan_ip": lan_ip,
                  "lan_cidr": 24, "router_ip": router, "nameservers": ns}

    TOPOLOGY_TARGET.write_text(json.dumps(target))
    TOPOLOGY_STATUS.unlink(missing_ok=True)
    script = BASE / "scripts" / "apply_topology.py"
    r = subprocess.run(
        ["systemd-run", "--unit", "xray-topology", "--collect",
         "/usr/bin/python3", str(script)],
        capture_output=True, text=True)
    if r.returncode != 0:
        raise HTTPException(500, f"Не удалось запустить переключение: {r.stderr.strip()}")
    fire_alert("topology_switch",
               f"Topology switch started: {_get_topology()} → {req.topology}")
    return {"ok": True, "target": target}

@app.get("/api/network/topology-status")
async def get_topology_status(u: str = Depends(auth_dep)):
    if not TOPOLOGY_STATUS.exists():
        return {"stage": "idle"}
    try:
        return json.loads(TOPOLOGY_STATUS.read_text())
    except Exception:
        return {"stage": "unknown"}

@app.get("/api/network/wan-status")
async def get_wan_status(u: str = Depends(auth_dep)):
    conf = _net_conf()
    if conf.get("TOPOLOGY") != "inline" or not conf.get("WAN_IF"):
        return {"topology": conf.get("TOPOLOGY", "loop"), "wan": None}
    return {"topology": "inline", "wan": _wan_status(conf["WAN_IF"])}

# ── Password / Factory Reset ───────────────────────────────────────────────────
@app.post("/api/change-password")
async def change_pw(req: PwReq, resp: Response, u: str = Depends(auth_dep)):
    s = load_settings()
    if not verify_password(req.current, s["auth"]["password_hash"]):
        raise HTTPException(403, "Wrong current password")
    s["auth"]["password_hash"] = hash_password(req.new_pw)
    save_settings(s)
    # Changing the password ends every session, which is the point of changing
    # it in a hurry. The person who just typed it keeps theirs: locking out the
    # administrator along with the intruder would teach them not to do this.
    tok = make_token(u)
    resp.set_cookie("token", tok, max_age=86400, httponly=True, samesite="lax")
    return {"ok": True, "token": tok, "sessions_ended": True}

@app.post("/api/factory-reset")
async def factory_reset(u: str = Depends(auth_dep)):
    save_settings(dict(DEFAULT_SETTINGS))
    apply_config(DEFAULT_SETTINGS, "factory_reset"); return {"ok": True}

# ── Terminal WebSocket ─────────────────────────────────────────────────────────
@app.websocket("/ws/terminal")
async def terminal_ws(websocket: WebSocket):
    token = websocket.query_params.get("token","") or websocket.cookies.get("token","")
    user  = verify_token(token)
    if not user: await websocket.close(code=4401); return

    s    = load_settings()
    mode = s.get("terminal", {}).get("mode", "full")
    extra_allow = s.get("terminal", {}).get("allowlist_extra", [])

    if mode == "disabled":
        await websocket.accept()
        await websocket.send_text("\r\n\033[31mТерминал отключён в настройках.\033[0m\r\n")
        await websocket.close(); return

    session_id = str(_uuid_mod.uuid4())
    _db.start_terminal_session(session_id, user, mode)

    await websocket.accept()
    pid, fd = pty.fork()
    if pid == 0:
        os.execvpe("bash",["bash","-i"],{**os.environ,"TERM":"xterm-256color",
                                         "HOME":os.environ.get("HOME","/root")})
        os._exit(1)
    loop = asyncio.get_event_loop()
    async def pty_to_ws():
        try:
            while True:
                try:
                    data = await loop.run_in_executor(None, os.read, fd, 4096)
                    if data: await websocket.send_bytes(data)
                    else: break
                except OSError: break
        except Exception: pass
    _pending_cmd: list[str] = [""]  # accumulate typed chars for audit

    async def ws_to_pty():
        try:
            while True:
                msg = await websocket.receive()
                if msg["type"] == "websocket.disconnect": break
                raw = msg.get("bytes") or (msg["text"].encode() if msg.get("text") else None)
                if not raw: continue
                try:
                    j = json.loads(raw)
                    if j.get("type") == "resize":
                        cols = max(1, int(j.get("cols",80))); rows = max(1,int(j.get("rows",24)))
                        fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH",rows,cols,0,0))
                        continue
                except Exception: pass

                # Accumulate command for allowlist check (on Enter key)
                char = raw.decode("utf-8", errors="replace")
                if char in ("\r", "\n"):
                    cmd = _pending_cmd[0].strip()
                    _pending_cmd[0] = ""
                    if cmd and mode in ("allowlist", "diagnostic"):
                        allowed, reason = _ft.terminal_command_allowed(cmd, mode, extra_allow)
                        if not allowed:
                            msg_bytes = f"\r\n\033[31m[BLOCKED] {reason}\033[0m\r\n".encode()
                            try: await websocket.send_bytes(msg_bytes)
                            except Exception: pass
                            # Don't write to PTY
                            continue
                    # Audit log
                    if cmd:
                        _db.log_terminal_command(session_id, cmd)
                else:
                    if char == "\x7f":  # backspace
                        _pending_cmd[0] = _pending_cmd[0][:-1]
                    elif char.isprintable():
                        _pending_cmd[0] += char

                try: os.write(fd, raw)
                except OSError: break
        except Exception: pass
    r_task = asyncio.create_task(pty_to_ws())
    w_task = asyncio.create_task(ws_to_pty())
    try:
        await asyncio.wait([r_task, w_task], return_when=asyncio.FIRST_COMPLETED)
    finally:
        _db.end_terminal_session(session_id)
        for t in [r_task, w_task]: t.cancel()
        # `bash -i` in a pty survives SIGTERM, so the old cleanup leaked BOTH the child
        # and the executor thread parked in os.read(fd): cancelling the asyncio task does
        # not interrupt a blocking read, and that read only EOFs once the child dies.
        # After ~13 leaked sessions the default asyncio thread pool was exhausted and every
        # NEW terminal upgraded to 101 but stayed blank (seen 2026-08-22, 14 stale bashes
        # up to 6 days old). Kill the whole process group with SIGKILL and reap it.
        for fn in [lambda: os.killpg(os.getpgid(pid), signal.SIGKILL),
                   lambda: os.kill(pid, signal.SIGKILL),
                   lambda: os.waitpid(pid, 0),
                   lambda: os.close(fd)]:
            try: fn()
            except Exception: pass
        try: await websocket.close()
        except Exception: pass

# ── P3 Pydantic models ────────────────────────────────────────────────────────
class GroupCreateReq(BaseModel):
    name: str; description: str = ""; routing_policy: str = "inherit"
class GroupUpdateReq(BaseModel):
    name: Optional[str] = None; description: Optional[str] = None
    routing_policy: Optional[str] = None
class GroupDevicesReq(BaseModel):
    devices: list[str]
class SubscriptionAddReq(BaseModel):
    name: str; url: str; type: str = "direct"
    enabled: bool = True; schedule: str = "@weekly"
class SubscriptionUpdateReq(BaseModel):
    name: Optional[str] = None; url: Optional[str] = None
    enabled: Optional[bool] = None; schedule: Optional[str] = None
class AdblockConfigReq(BaseModel):
    enabled: bool; use_starter_list: bool = True
    custom_rules: list[str] = []; allowlist: list[str] = []
class ProxyConfigReq(BaseModel):
    enabled: bool; port: int = 1080; restrict_to_home: bool = False
    auth_enabled: bool = False; username: str = ""; password: str = ""
class AdguardReq(BaseModel):
    enabled: bool
    location: Optional[str] = None       # e.g. "United States"; None = leave current location
    post_quantum: Optional[bool] = None  # None = leave as-is; changing it reconnects the tunnel
class SchedulerTaskCreateReq(BaseModel):
    name: str; type: str; enabled: bool = True; schedule: str = "@daily"
class SchedulerTaskUpdateReq(BaseModel):
    name: Optional[str] = None; enabled: Optional[bool] = None
    schedule: Optional[str] = None
class TerminalSettingsReq(BaseModel):
    mode: str; allowlist_extra: list[str] = []
class AnalyticsSettingsReq(BaseModel):
    enabled: bool; retention_days: int = 30

# ── Device Groups endpoints ───────────────────────────────────────────────────
@app.get("/api/groups")
async def get_groups(u: str = Depends(auth_dep)):
    s = load_settings()
    # Enrich with device count
    groups = []
    for g in s.get("groups", []):
        groups.append({**g, "device_count": len(g.get("devices", []))})
    return {"groups": groups}

@app.post("/api/groups")
async def create_group(req: GroupCreateReq, u: str = Depends(auth_dep)):
    errs = _ft.validate_group({"name": req.name, "routing_policy": req.routing_policy}, load_settings())
    if errs: raise HTTPException(400, "; ".join(errs))
    s = load_settings(); old_s = dict(s)
    gid = str(_uuid_mod.uuid4())
    s.setdefault("groups", []).append({
        "id": gid, "name": req.name.strip(), "description": req.description.strip(),
        "routing_policy": req.routing_policy, "devices": []})
    save_settings(s)
    ok, err = apply_config(s, "group_create", _pre_settings=old_s)
    return {"ok": ok, "error": err or None, "id": gid}

@app.patch("/api/groups/{gid}")
async def update_group(gid: str, req: GroupUpdateReq, u: str = Depends(auth_dep)):
    s = load_settings(); old_s = dict(s)
    grp = next((g for g in s.get("groups", []) if g["id"] == gid), None)
    if not grp: raise HTTPException(404, "Group not found")
    if req.name is not None: grp["name"] = req.name.strip()[:64]
    if req.description is not None: grp["description"] = req.description.strip()[:256]
    if req.routing_policy is not None:
        if req.routing_policy not in (*_ft.GROUP_POLICIES, *_profiles.ids(load_settings())):
            raise HTTPException(400, f"Invalid policy")
        grp["routing_policy"] = req.routing_policy
    save_settings(s)
    ok, err = apply_config(s, "group_update", _pre_settings=old_s)
    return {"ok": ok, "error": err or None}

@app.delete("/api/groups/{gid}")
async def delete_group(gid: str, u: str = Depends(auth_dep)):
    s = load_settings(); old_s = dict(s)
    before = len(s.get("groups", []))
    s["groups"] = [g for g in s.get("groups", []) if g["id"] != gid]
    if len(s["groups"]) == before: raise HTTPException(404, "Group not found")
    save_settings(s)
    ok, err = apply_config(s, "group_delete", _pre_settings=old_s)
    return {"ok": ok, "error": err or None}

@app.put("/api/groups/{gid}/devices")
async def set_group_devices(gid: str, req: GroupDevicesReq, u: str = Depends(auth_dep)):
    s = load_settings(); old_s = dict(s)
    grp = next((g for g in s.get("groups", []) if g["id"] == gid), None)
    if not grp: raise HTTPException(404, "Group not found")
    grp["devices"] = req.devices[:200]  # cap at 200 devices per group
    save_settings(s)
    ok, err = apply_config(s, "group_devices_change", _pre_settings=old_s)
    return {"ok": ok, "error": err or None}

# ── Subscriptions endpoints ───────────────────────────────────────────────────
@app.get("/api/subscriptions")
async def get_subscriptions(u: str = Depends(auth_dep)):
    s = load_settings()
    subs = []
    for sub in s.get("subscriptions", []):
        subs.append({**sub, "rule_count": _db.count_subscription_rules(sub["id"])})
    return {"subscriptions": subs}

@app.post("/api/subscriptions")
async def add_subscription(req: SubscriptionAddReq, u: str = Depends(auth_dep)):
    if req.type not in _ft.SUBSCRIPTION_TYPES:
        raise HTTPException(400, f"type must be one of {_ft.SUBSCRIPTION_TYPES}")
    # Validate URL
    try:
        p = urllib.parse.urlparse(req.url)
        if p.scheme not in ("http", "https"):
            raise ValueError
    except Exception:
        raise HTTPException(400, "Invalid URL")
    s = load_settings()
    sid = str(_uuid_mod.uuid4())
    s.setdefault("subscriptions", []).append({
        "id": sid, "name": req.name.strip()[:64], "url": req.url.strip(),
        "type": req.type, "enabled": req.enabled, "schedule": req.schedule,
        "last_update": None, "last_error": None})
    save_settings(s)
    return {"ok": True, "id": sid}

@app.patch("/api/subscriptions/{sid}")
async def update_subscription(sid: str, req: SubscriptionUpdateReq, u: str = Depends(auth_dep)):
    s = load_settings()
    sub = next((x for x in s.get("subscriptions", []) if x["id"] == sid), None)
    if not sub: raise HTTPException(404, "Subscription not found")
    if req.name     is not None: sub["name"]     = req.name.strip()[:64]
    if req.url      is not None: sub["url"]      = req.url.strip()
    if req.enabled  is not None: sub["enabled"]  = req.enabled
    if req.schedule is not None: sub["schedule"] = req.schedule
    save_settings(s)
    return {"ok": True}

@app.delete("/api/subscriptions/{sid}")
async def delete_subscription(sid: str, u: str = Depends(auth_dep)):
    s = load_settings(); old_s = dict(s)
    before = len(s.get("subscriptions", []))
    s["subscriptions"] = [x for x in s.get("subscriptions", []) if x["id"] != sid]
    if len(s["subscriptions"]) == before: raise HTTPException(404, "Not found")
    _db.delete_subscription_rules(sid)
    save_settings(s)
    ok, err = apply_config(s, "subscription_delete", _pre_settings=old_s)
    return {"ok": ok, "error": err or None}

@app.post("/api/subscriptions/{sid}/update")
async def refresh_subscription(sid: str, u: str = Depends(auth_dep)):
    s = load_settings()
    sub = next((x for x in s.get("subscriptions", []) if x["id"] == sid), None)
    if not sub: raise HTTPException(404, "Not found")
    loop = asyncio.get_event_loop()
    try:
        text = await loop.run_in_executor(None, _ft.fetch_subscription, sub["url"])
        rules, errs = _ft.parse_subscription_content(text, sub.get("type","direct"))
        dry_run = {"add": len(rules), "remove": _db.count_subscription_rules(sid),
                   "parse_errors": errs}
    except Exception as e:
        # Update error state
        s2 = load_settings()
        for x in s2.get("subscriptions", []):
            if x["id"] == sid:
                x["last_error"] = str(e)[:200]
        save_settings(s2)
        return {"ok": False, "error": str(e)[:200]}

    # An empty result is a failed fetch, not an empty list: storing it would
    # take the whole subscription out of routing without a word. The scheduled
    # refresh refuses it too.
    if not rules:
        why = "empty result, previous rules kept" + (f": {errs[0]}" if errs else "")
        s2 = load_settings()
        for x in s2.get("subscriptions", []):
            if x["id"] == sid:
                x["last_error"] = why[:200]
        save_settings(s2)
        return {"ok": False, "error": why[:200], "parse_errors": errs}

    # Apply
    _db.replace_subscription_rules(sid, rules)
    s2 = load_settings(); old_s = dict(s2)
    for x in s2.get("subscriptions", []):
        if x["id"] == sid:
            x["last_update"] = datetime.now(timezone.utc).isoformat()
            x["last_error"]  = None
    save_settings(s2)
    ok, err = apply_config(s2, "subscription_update", _pre_settings=old_s)
    return {"ok": ok, "error": err or None, "rule_count": len(rules),
            "dry_run": dry_run, "parse_errors": errs}

# ── Sources ───────────────────────────────────────────────────────────────────
# The subscription machinery above applies five kinds of list. sources.py
# describes every kind Shunt can be given -- including the ones not applied yet
# -- so the interface can say what a type costs before it is accepted, and so
# the manifest format has one place to live.
#
# Reading is what ships here. Writing a manifest changes nothing on anyone's
# machine; reading one rewrites routing for a whole household, so import lands
# with the preview it needs rather than ahead of it.

@app.get("/api/sources/types")
async def get_source_types(u: str = Depends(auth_dep)):
    return {"version": _src.MANIFEST_VERSION, "types": _src.type_table()}

@app.get("/api/sources/manifest")
async def export_sources_manifest(include_private: bool = False,
                                  u: str = Depends(auth_dep)):
    """The gateway's own sources, as a manifest someone else could import."""
    s = load_settings()
    m = _src.manifest_from_settings(s, include_private=include_private)
    return {"manifest": m, "omitted": bool(m.get("note")) and not include_private}

# ── Adblock endpoints ─────────────────────────────────────────────────────────
@app.get("/api/adblock")
async def get_adblock(u: str = Depends(auth_dep)):
    s = load_settings()
    cfg = s.get("adblock", DEFAULT_SETTINGS["adblock"])
    lines = _ft.build_adblock_dnsmasq_lines(s)
    return {**cfg, "total_blocked_domains": len(lines)}

@app.put("/api/adblock")
async def set_adblock(req: AdblockConfigReq, u: str = Depends(auth_dep)):
    s = load_settings(); old_s = dict(s)
    s["adblock"] = {"enabled": req.enabled, "use_starter_list": req.use_starter_list,
                    "custom_rules": req.custom_rules[:500],
                    "allowlist": req.allowlist[:200]}
    save_settings(s)
    ok, err = apply_dns_config(s.get("dns", {}), settings=s)
    if ok: ok2, err2 = apply_config(s, "adblock_change", _pre_settings=old_s)
    else:  ok2, err2 = ok, err
    return {"ok": ok and ok2, "error": (err or err2) or None}

@app.post("/api/adblock/test")
async def test_adblock_domain(req: RouteTestReq, u: str = Depends(auth_dep)):
    domain = req.target.strip()
    if not re.match(r'^[a-zA-Z0-9.\-]+$', domain):
        raise HTTPException(400, "Invalid domain")
    s = load_settings()
    blocked, reason = _ft.is_domain_blocked(domain, s)
    return {"domain": domain, "blocked": blocked, "reason": reason}

# ── SOCKS proxy endpoints ─────────────────────────────────────────────────────
@app.get("/api/proxy")
async def get_proxy(u: str = Depends(auth_dep)):
    st = _proxy_state()
    st["mgmt_ip"] = _get_mgmt_ip()
    st["listening"] = False
    if st["enabled"]:
        try:
            r = subprocess.run(["ss", "-tlnH", "sport", "=", f":{st['port']}"],
                               capture_output=True, text=True)
            st["listening"] = bool(r.stdout.strip())
        except Exception:
            pass
    return st

@app.put("/api/proxy")
async def set_proxy(req: ProxyConfigReq, u: str = Depends(auth_dep)):
    ok, err = apply_proxy(req.enabled, req.port, req.restrict_to_home,
                          req.auth_enabled, req.username, req.password)
    if ok:
        s = load_settings()
        # mirror for export/record; password is NOT persisted here (lives in sing-box config)
        s["proxy"] = {"enabled": req.enabled, "port": int(req.port),
                      "restrict_to_home": req.restrict_to_home,
                      "auth": {"enabled": req.auth_enabled,
                               "username": req.username if req.auth_enabled else "",
                               "password": ""}}
        save_settings(s)
    return {"ok": ok, "error": err or None}

# ── AdGuard VPN egress endpoints ──────────────────────────────────────────────
_AGVPN = ["runuser", "-u", "agvpn", "--", "env", "HOME=/var/lib/agvpn", "adguardvpn-cli"]

MEASUREMENT_STALE_SEC = 180

def _measured_path() -> dict:
    """
    The ladder's last verdict, with its age.

    The health monitor walks it every sixty seconds and writes it down; reading
    that costs nothing and means every part of the interface answers from the
    same measurement instead of each inventing its own opinion. An absent or
    stale file is reported as "not measured", never as good news.
    """
    try:
        d = json.loads((LOGS / "diagnosis.json").read_text())
    except (OSError, ValueError):
        return {"known": False}
    age = time.time() - d.get("ts", 0)
    if age > MEASUREMENT_STALE_SEC:
        return {"known": False, "stale": True, "age": int(age)}
    return {"known": True, "age": int(age), "healthy": bool(d.get("healthy")),
            "first_unmet": d.get("first_unmet"), "summary": d.get("summary", ""),
            "owner": d.get("owner")}

def _adguard_status() -> dict:
    """
    Whether the tunnel is carrying, not whether its process is running.

    This used to be `service is active AND something listens on 1081`, and both
    halves were true throughout the September outage while nothing moved -- the
    watchdog's own comment says so: "the SOCKS listener can stay UP while the
    tunnel is dead". The interface showed a green light at a household with no
    internet. The service state is still reported, as a fact about the service;
    "connected" now means the egress was measured carrying traffic.
    """
    st = {"connected": False, "location": None, "service": "unknown",
          "listener": False, "measured": False}
    try:
        st["service"] = subprocess.run(["systemctl", "is-active", "adguardvpn"],
                                       capture_output=True, text=True).stdout.strip()
        lst = subprocess.run(["ss", "-tlnH", "sport", "=", ":1081"],
                             capture_output=True, text=True).stdout
        st["listener"] = bool(lst.strip())
    except Exception:
        pass
    m = _measured_path()
    if m.get("known"):
        st["measured"] = True
        # A break anywhere in the chain means the tunnel is not carrying. Whose
        # fault it is belongs in the summary, not in this boolean.
        st["connected"] = bool(m.get("healthy"))
        st["why"] = m.get("summary")
        st["measured_age"] = m.get("age")
    return st

def _set_adguard_location(loc: str) -> bool:
    """Persist the location in the systemd unit's ExecStart. Caller restarts the service."""
    # \w is Unicode here: the CLI's own list has "São Paulo" and "Chișinău", and an
    # ASCII-only filter turned them into names it does not know. Quotes and
    # backslashes still cannot get into the unit file.
    loc = re.sub(r'[^\w ,.\-]', '', loc)[:64].strip()
    if not loc:
        return False
    unit = Path("/etc/systemd/system/adguardvpn.service")
    try:
        txt = unit.read_text()
        txt = re.sub(r'connect --(?:location "[^"]*"|fastest)', f'connect --location "{loc}"', txt)
        unit.write_text(txt)
        subprocess.run(["systemctl", "daemon-reload"], capture_output=True)
        return True
    except Exception:
        return False

def _set_adguard_pq(on: bool) -> bool:
    """Set post-quantum crypto in the AdGuard CLI config. Takes effect on the next
    handshake, so the caller restarts the service to apply it."""
    try:
        r = subprocess.run(_AGVPN + ["config", "set-post-quantum", "on" if on else "off"],
                           capture_output=True, text=True, timeout=25)
        return r.returncode == 0
    except Exception:
        return False

def _adguard_protocol() -> Optional[str]:
    """The protocol the CLI will use, read back from its own config. The page kept
    no copy, so after a reload the selector said "do not change" whatever was set."""
    try:
        r = subprocess.run(_AGVPN + ["config", "show"], capture_output=True,
                           text=True, timeout=10)
    except Exception:
        return None
    m = re.search(r"^\s*Protocol:\s*(\S+)", re.sub(r"\x1b\[[0-9;]*m", "", r.stdout or ""), re.M)
    return m.group(1).lower() if m else None

@app.get("/api/adguard")
async def get_adguard(u: str = Depends(auth_dep)):
    s = load_settings()
    ag = s.get("adguard", DEFAULT_SETTINGS["adguard"])
    svc = subprocess.run(["systemctl", "is-active", "adguardvpn"],
                         capture_output=True, text=True).stdout.strip()
    st = _adguard_status()
    return {"enabled": ag.get("enabled", False), "socks_port": ag.get("socks_port", 1081),
            "location": ag.get("location"), "post_quantum": ag.get("post_quantum", False),
            "protocol": _adguard_protocol(),
            "service": svc, "connected": st["connected"], "exit_location": st["location"]}

def _parse_adguard_license(out: str) -> dict:
    """Read `adguardvpn-cli license`. Its wording is the only interface there is,
    so anything unrecognised is passed through as text rather than guessed at."""
    out = re.sub(r"\x1b\[[0-9;]*m", "", out or "")
    lic = {"logged_in": False, "account": None, "plan": None,
           "devices": None, "valid_until": None, "text": out.strip()[:400]}
    m = re.search(r"Logged in as\s+(\S+)", out)
    if m:
        lic["logged_in"] = True
        lic["account"] = m.group(1)
    m = re.search(r"using the\s+(\S+)\s+version", out)
    if m:
        lic["plan"] = m.group(1).upper()
    m = re.search(r"Up to\s+(\d+)\s+devices", out)
    if m:
        lic["devices"] = int(m.group(1))
    m = re.search(r"valid until\s+(\d{4}-\d{2}-\d{2})", out)
    if m:
        lic["valid_until"] = m.group(1)
    return lic

@app.get("/api/adguard/license")
async def get_adguard_license(u: str = Depends(auth_dep)):
    try:
        r = subprocess.run(_AGVPN + ["license"], capture_output=True, text=True, timeout=25)
    except Exception as e:
        return {"ok": False, "error": str(e)[:200]}
    lic = _parse_adguard_license((r.stdout or "") + (r.stderr or ""))
    lic["ok"] = True
    return lic

@app.get("/api/adguard/locations")
async def get_adguard_locations(u: str = Depends(auth_dep)):
    """Live ping estimates from the AdGuard CLI. Must run as the agvpn user: the session
    lives in its HOME, root has none (that is why adguardvpn-cli in the web terminal
    asks to log in)."""
    try:
        r = subprocess.run(_AGVPN + ["list-locations"], capture_output=True,
                           text=True, timeout=45)
    except Exception as e:
        return {"ok": False, "error": str(e), "locations": []}
    out = re.sub(r"\x1b\[[0-9;]*m", "", r.stdout or "")
    locs = []
    for line in out.splitlines():
        line = line.strip()
        if not line or line.startswith("ISO"):
            continue
        parts = re.split(r"\s{2,}", line)
        if len(parts) < 4:
            continue
        try:
            ping = int(parts[3])
        except ValueError:
            continue
        locs.append({"iso": parts[0], "country": parts[1], "city": parts[2], "ping": ping})
    locs.sort(key=lambda x: x["ping"])
    ag = load_settings().get("adguard", {})
    return {"ok": True, "current": ag.get("location"), "count": len(locs), "locations": locs}

@app.put("/api/adguard")
async def set_adguard(req: AdguardReq, u: str = Depends(auth_dep)):
    s = load_settings(); old = dict(s)
    ag = s.setdefault("adguard", dict(DEFAULT_SETTINGS["adguard"]))
    pq_changed = (req.post_quantum is not None
                  and bool(req.post_quantum) != bool(ag.get("post_quantum", False)))
    ag["enabled"] = req.enabled
    if req.location:
        ag["location"] = req.location
    if req.post_quantum is not None:
        ag["post_quantum"] = bool(req.post_quantum)
    save_settings(s)
    restart = False
    if pq_changed:
        restart = _set_adguard_pq(bool(req.post_quantum)) or restart
    if req.location:
        restart = _set_adguard_location(req.location) or restart
    if restart:          # single reconnect applies both the new location and the PQ handshake
        subprocess.run(["systemctl", "restart", "adguardvpn"], capture_output=True)
    # regenerate xray.json: proxy outbound = socks->AdGuard when enabled, else the VPN key
    ok, err = apply_config(s, "adguard_egress", _pre_settings=old)
    return {"ok": ok, "error": err or None}

# ── Scheduler endpoints ───────────────────────────────────────────────────────
@app.get("/api/scheduler")
async def get_scheduler(u: str = Depends(auth_dep)):
    s = load_settings()
    tasks = []
    for t in s.get("scheduler_tasks", []):
        nxt = _ft.next_run_ts(t)
        history = _db.list_scheduler_history(t["id"], limit=1)
        tasks.append({**t, "next_run_ts": nxt, "recent": history[0] if history else None})
    return {"tasks": tasks}

@app.post("/api/scheduler")
async def create_task(req: SchedulerTaskCreateReq, u: str = Depends(auth_dep)):
    if req.type not in _ft.SCHEDULER_TASK_TYPES:
        raise HTTPException(400, f"type must be one of {_ft.SCHEDULER_TASK_TYPES}")
    s = load_settings()
    tid = str(_uuid_mod.uuid4())
    s.setdefault("scheduler_tasks", []).append({
        "id": tid, "name": req.name.strip()[:64],
        "type": req.type, "enabled": req.enabled,
        "schedule": req.schedule, "last_run_ts": 0,
        "last_result": "", "last_error": ""})
    save_settings(s)
    return {"ok": True, "id": tid}

@app.patch("/api/scheduler/{tid}")
async def update_task(tid: str, req: SchedulerTaskUpdateReq, u: str = Depends(auth_dep)):
    s = load_settings()
    task = next((t for t in s.get("scheduler_tasks", []) if t["id"] == tid), None)
    if not task: raise HTTPException(404, "Task not found")
    if req.name    is not None: task["name"]    = req.name.strip()[:64]
    if req.enabled is not None: task["enabled"] = req.enabled
    if req.schedule is not None: task["schedule"] = req.schedule
    save_settings(s); return {"ok": True}

@app.delete("/api/scheduler/{tid}")
async def delete_task(tid: str, u: str = Depends(auth_dep)):
    s = load_settings()
    before = len(s.get("scheduler_tasks", []))
    s["scheduler_tasks"] = [t for t in s.get("scheduler_tasks", []) if t["id"] != tid]
    if len(s["scheduler_tasks"]) == before: raise HTTPException(404, "Task not found")
    save_settings(s); return {"ok": True}

@app.post("/api/scheduler/{tid}/run")
async def run_task_now(tid: str, u: str = Depends(auth_dep)):
    s = load_settings()
    task = next((t for t in s.get("scheduler_tasks", []) if t["id"] == tid), None)
    if not task: raise HTTPException(404, "Task not found")
    start = time.time()
    result, detail = await _ft.run_scheduled_task(task, s)
    duration = time.time() - start
    _db.log_scheduler_run(tid, task.get("name","?"), duration, result, detail)
    return {"ok": result == "ok", "result": result, "detail": detail}

@app.get("/api/scheduler/{tid}/history")
async def get_task_history(tid: str, u: str = Depends(auth_dep)):
    return {"history": _db.list_scheduler_history(tid, limit=20)}

# ── Terminal settings endpoints ───────────────────────────────────────────────
@app.get("/api/terminal/settings")
async def get_terminal_settings(u: str = Depends(auth_dep)):
    s = load_settings()
    cfg = s.get("terminal", {"mode": "full", "allowlist_extra": []})
    return {**cfg, "builtin_allowlist": _ft.TERMINAL_BUILTIN_ALLOWLIST}

@app.put("/api/terminal/settings")
async def set_terminal_settings(req: TerminalSettingsReq, u: str = Depends(auth_dep)):
    if req.mode not in _ft.TERMINAL_MODES:
        raise HTTPException(400, f"mode must be one of {_ft.TERMINAL_MODES}")
    s = load_settings()
    s["terminal"] = {"mode": req.mode, "allowlist_extra": req.allowlist_extra[:100]}
    save_settings(s); return {"ok": True}

@app.get("/api/terminal/audit")
async def get_terminal_audit(u: str = Depends(auth_dep)):
    return {"sessions": _db.list_terminal_sessions(limit=50)}

# ── Analytics endpoints ───────────────────────────────────────────────────────
@app.get("/api/analytics/summary")
async def analytics_summary(hours: int = 24, u: str = Depends(auth_dep)):
    hours = max(1, min(hours, 168))  # 1h – 1 week
    loop  = asyncio.get_event_loop()
    data  = await loop.run_in_executor(None, _db.get_traffic_summary, hours)
    return data

@app.get("/api/analytics/series")
async def analytics_series(hours: int = 24, u: str = Depends(auth_dep)):
    hours = max(1, min(hours, 168))
    loop  = asyncio.get_event_loop()
    data  = await loop.run_in_executor(None, _db.get_hourly_series, hours)
    return {"series": data}

@app.get("/api/analytics/settings")
async def get_analytics_settings(u: str = Depends(auth_dep)):
    s = load_settings()
    return s.get("analytics", DEFAULT_SETTINGS["analytics"])

@app.put("/api/analytics/settings")
async def set_analytics_settings(req: AnalyticsSettingsReq, u: str = Depends(auth_dep)):
    if req.retention_days < 1 or req.retention_days > 365:
        raise HTTPException(400, "retention_days must be 1–365")
    s = load_settings()
    s["analytics"] = {"enabled": req.enabled, "retention_days": req.retention_days}
    save_settings(s); return {"ok": True}

# ── Update Center endpoints ───────────────────────────────────────────────────
@app.get("/api/updates/check")
async def check_updates(u: str = Depends(auth_dep)):
    loop = asyncio.get_event_loop()
    xray_ver = get_xray_core_version()
    xray_info, gw_info, comp = await asyncio.gather(
        loop.run_in_executor(None, _ft.check_xray_update, xray_ver),
        loop.run_in_executor(None, _ft.check_gateway_update, VERSION),
        loop.run_in_executor(None, _components.check_components),
    )
    # Cache result
    s = load_settings()
    s["update_cache"] = {"ts": int(time.time()), "xray": xray_info, "gateway": gw_info,
                         "components": comp}
    save_settings(s)
    return {"xray": xray_info, "gateway": gw_info, "components": comp,
            "checked_at": datetime.now(timezone.utc).isoformat()}

@app.get("/api/updates/cached")
async def get_cached_updates(u: str = Depends(auth_dep)):
    s = load_settings()
    return s.get("update_cache", {})

@app.post("/api/updates/xray-core")
async def update_xray_core(u: str = Depends(auth_dep)):
    """
    Retired in component-updates stage 1: it installed whatever upstream
    called latest, unverified, over a file dpkg owns, inside this request,
    and never checked the result. Stage 2's updater replaces it.
    """
    raise HTTPException(410, "Обновление xray отсюда отключено: оно вернётся с проверкой и откатом")


class AutoUpdateReq(BaseModel):
    auto: bool

@app.post("/api/updates/auto")
async def set_auto_update(req: AutoUpdateReq, u: str = Depends(auth_dep)):
    """Arm or disarm the daily timer that installs releases unattended."""
    s = load_settings()
    s.setdefault("updates", {})["auto"] = bool(req.auto)
    save_settings(s)
    # The timer is what actually makes it happen, so it follows the setting
    # rather than sitting armed and reading a flag that says no.
    action = ["enable", "--now"] if req.auto else ["disable", "--now"]
    subprocess.run(["systemctl", *action, "shunt-selfupdate.timer"],
                   capture_output=True)
    return {"ok": True, "auto": bool(req.auto)}

@app.post("/api/updates/gateway")
async def update_gateway(u: str = Depends(auth_dep)):
    """
    Start the upgrade and return immediately.

    Installing the package restarts this very process, so the work cannot
    happen inside the request: systemd-run hands it to a transient unit that
    outlives the interface, and the caller watches the status file instead of
    waiting for a response that will never arrive.
    """
    cached = load_settings().get("update_cache", {}).get("gateway", {})
    latest = cached.get("latest")
    if not latest:
        raise HTTPException(400, "Check for updates first")
    if not cached.get("update_available"):
        return {"ok": True, "message": "Already up to date"}
    if subprocess.run(["systemctl", "is-active", "--quiet", "shunt-self-update"],
                      capture_output=True).returncode == 0:
        return {"ok": False, "error": "An update is already running"}

    create_snapshot("pre_gateway_update")
    r = subprocess.run(
        ["systemd-run", "--unit=shunt-self-update", "--collect",
         "--description=Shunt self-update",
         "/opt/shunt/scripts/self-update.sh", "apply", str(latest)],
        capture_output=True, text=True)
    if r.returncode != 0:
        return {"ok": False, "error": (r.stderr or r.stdout or "").strip()[:300]}
    _db.log_update("shunt", VERSION, str(latest), "started", "self-update started")
    return {"ok": True, "started": True, "to": latest}

@app.get("/api/updates/gateway/status")
async def gateway_update_status(u: str = Depends(auth_dep)):
    """Where the upgrade got to. Read from disk: the process that wrote it is
    usually the one that just restarted this one."""
    running = subprocess.run(
        ["systemctl", "is-active", "--quiet", "shunt-self-update"],
        capture_output=True).returncode == 0
    f = BASE / "logs" / "self-update.json"
    st = {}
    if f.exists():
        try: st = json.loads(f.read_text())
        except Exception: st = {"state": "unknown", "message": "status file unreadable"}
    auto = bool(load_settings().get("updates", {}).get("auto"))
    return {"running": running, "status": st, "version": VERSION, "auto": auto}

@app.get("/api/updates/history")
async def get_update_history(u: str = Depends(auth_dep)):
    return {"history": _db.list_update_history(limit=20)}

# ── Favicon ───────────────────────────────────────────────────────────────────
# Shield (blue) + two routing arrows (white → VPN, green ← Direct)
# Matches UI accent colors: --accent #6c8ef5, --green #34d399, --bg #0f1117
_FAVICON_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 200 200">'
    '<rect width="200" height="200" rx="40" fill="#0f1117"/>'
    '<path d="M100 18L172 46L172 110C172 150 142 175 100 188C58 175 28 150 28 110L28 46Z"'
    ' fill="#6c8ef5"/>'
    '<path d="M100 18L172 46L172 76L28 76L28 46Z" fill="#ffffff" opacity="0.1"/>'
    '<line x1="54" y1="90" x2="130" y2="90" stroke="#ffffff" stroke-width="14"'
    ' stroke-linecap="round"/>'
    '<polyline points="116,76 132,90 116,104" stroke="#ffffff" stroke-width="14"'
    ' fill="none" stroke-linecap="round" stroke-linejoin="round"/>'
    '<line x1="146" y1="128" x2="70" y2="128" stroke="#34d399" stroke-width="14"'
    ' stroke-linecap="round"/>'
    '<polyline points="84,114 68,128 84,142" stroke="#34d399" stroke-width="14"'
    ' fill="none" stroke-linecap="round" stroke-linejoin="round"/>'
    '</svg>'
)

@app.get("/favicon.svg")
async def favicon_svg():
    return Response(_FAVICON_SVG, media_type="image/svg+xml",
                    headers={"Cache-Control": "public, max-age=86400"})

@app.get("/favicon.ico")
async def favicon_ico():
    # Modern browsers accept SVG for .ico; serves the same asset
    return Response(_FAVICON_SVG, media_type="image/svg+xml",
                    headers={"Cache-Control": "public, max-age=86400"})

# ── Static assets ──────────────────────────────────────────────────────────────
@app.get("/static/{path:path}")
async def serve_static(path: str):
    """Serve files from the static directory with a correct content type.

    Must stay ahead of the SPA catch-all below, which otherwise answers every
    /static/* request with index.html. That went unnoticed while index.html was
    the only asset; once the xterm bundles were vendored locally they came back
    as text/html, Terminal was never defined and the connect button did nothing.
    """
    root = STATIC.resolve()
    target = (root / path).resolve()
    if not str(target).startswith(str(root) + os.sep) or not target.is_file():
        raise HTTPException(404, "not found")
    media, _ = mimetypes.guess_type(target.name)
    return FileResponse(target, media_type=media or "application/octet-stream",
                        headers={"Cache-Control": "no-cache"})


# Register before the SPA catch-all so profile GETs never return HTML.
import profile_api as _profile_api
import sys as _sys
_profile_api.register(app, _sys.modules[__name__])

# ── SPA ────────────────────────────────────────────────────────────────────────
@app.get("/{full_path:path}")
async def serve_spa(full_path: str):
    html_path = STATIC / "index.html"
    if html_path.exists():
        # A package can be updated without changing VERSION. Content hashes
        # give changed assets new URLs even when a browser still considers the
        # old, unversioned response fresh. No frontend build step is needed.
        root = STATIC.resolve()

        def version_asset(match):
            prefix, url, quote = match.groups()
            target = (root / url.removeprefix("/static/")).resolve()
            if not target.is_relative_to(root) or not target.is_file():
                return match.group(0)
            revision = hashlib.sha256(target.read_bytes()).hexdigest()[:16]
            return f"{prefix}{url}?v={revision}{quote}"

        html = re.sub(r'''((?:src|href)=["'])(/static/[^"'?]+)(["'])''',
                      version_asset, html_path.read_text())
        return HTMLResponse(html, headers={"Cache-Control": "no-cache"})
    return HTMLResponse("<h1>UI not installed</h1>", 500)

if __name__ == "__main__":
    uvicorn.run("main:app", host="0.0.0.0", port=80, log_level="warning")
