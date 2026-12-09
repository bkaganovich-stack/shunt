#!/usr/bin/env python3
"""
Restart the tunnel when the tunnel is what is broken — and only then.

The shell version this replaces restarted AdGuard every two minutes for hours
during the September outage, while the fault was two layers below it and no
restart could have helped. It had a cooldown but no memory: after each restart
it cleared its own failure counter, so it would do the same thing again forever.

It also logged a "direct path" reading that was never real. It pinged the
provider's gateway, which answers no ICMP at all -- so the line read 0% loss
while the tunnel's own tun device was answering for it, and reads 100% loss now
that ICMP goes out properly. A number that was fiction in both directions, put
in front of whoever had to read the log next.

So this asks the ladder first. If the break is above us -- no cable, no address,
no gateway, no internet -- there is nothing here to restart and saying so is the
whole job. If the tunnel really is the first thing unmet, restart it, but count
the attempts: the fourth one in half an hour is not a fix in progress, it is
proof the diagnosis is wrong, and it escalates instead.
"""
import json
import re
import subprocess
import sys
import time
from pathlib import Path

BASE = Path("/opt/shunt")
sys.path.insert(0, str(BASE / "scripts"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
# egresses.py lives with the web application: /opt/shunt/web when installed,
# src/web beside src/scripts in the repository.
sys.path.insert(0, str(BASE / "web"))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "web"))

import diagnose as dg  # noqa: E402

LOG = BASE / "logs" / "agwatch.log"
STATE = Path("/run/shunt-agwatch-state.json")
ATTENTION = BASE / "logs" / "attention.json"
NET_CONF = BASE / "config" / "network.conf"

REMEDY = "restart-adguard"
OWN_KINDS = ("egress", "uplink")
MAX_ATTEMPTS = 3
WINDOW_SEC = 1800
# A client that has just started is not a dead one. While AdGuard's servers
# are slow, its location request alone times out after about twenty seconds
# before it connects. On 2026-11-18, right after the 1.8.3 update, the
# watchdog checked 12, 21 and 20 seconds into three starts, called each one
# dead, and spent all three attempts on a client that was still connecting.
GRACE_SEC = 120

# A tunnel can answer every check and still be useless. On Sep 25 one AdGuard
# endpoint carried 0.1-0.6 Mbit/s for the whole house while the neighbouring
# one carried 12-19; the ladder called it healthy throughout and YouTube on the
# TV barely moved. So the healthy path also measures, cheaply: 2 MB every 15
# minutes (~190 MB a day), and one confirming sample a minute later against a
# different host before anything is said, so one slow CDN node is not blamed on
# the tunnel. The household shares the tunnel with the probe, but a working one
# still leaves it several Mbit/s.
SOCKS = "127.0.0.1:1081"
SETTINGS = BASE / "config" / "settings.json"


def active_egress() -> tuple[str, str, str]:
    """
    (id, label, socks) of the egress carrying the house now.

    The speed and service checks are about what the household gets, so they
    measure whichever egress that is -- AdGuard, the own cascade or FPTN. The
    ladder and the restarts below stay AdGuard's: they diagnose its client.
    """
    try:
        import egresses as eg
        s = json.loads(SETTINGS.read_text())
        ident = eg.active(s)
        if ident:
            return ident, eg.label(s, ident), "%s:%s" % eg.socks(s, ident)
    except Exception:
        pass
    return "adguard", "AdGuard VPN", SOCKS


def egress_for(host: str) -> tuple[str, str, str]:
    """
    (id, label, socks) of the egress a site's traffic actually takes: the one
    a profile rule pins it to, when that egress is on, else the house's.

    Checking Gemini through the house's egress after Google was pinned to
    WARP would keep reporting a refusal nobody meets (2026-10-20).
    """
    try:
        import egresses as eg
        import profiles
        s = json.loads(SETTINGS.read_text())
        profile = s.get("fallback_saved_profile") or s.get("profile", "all_except_ru")
        for r in profiles.effective(s, profile).get("custom_rules", []):
            v = r.get("value", "")
            if r.get("kind") == "full" and host != v:
                continue
            if r.get("kind") == "domain" and not (host == v or host.endswith("." + v)):
                continue
            if r.get("kind") not in ("full", "domain"):
                continue
            route = r.get("route", "")
            if route.startswith("egress:") and eg.enabled(s, route[7:]):
                ident = route[7:]
                return ident, eg.label(s, ident), "%s:%s" % eg.socks(s, ident)
            break
    except Exception:
        pass
    return active_egress()
SPEED_EVERY = 900
SLOW_MBIT = 2.0
SLOW_CONFIRM = 2
SPEED_TARGETS = (
    ("https://speed.cloudflare.com/__down?bytes=2000000", None),
    ("https://proof.ovh.net/files/10Mb.dat", "0-1999999"),
)


def log(msg: str) -> None:
    line = "%s %s" % (time.strftime("%F %T"), msg)
    try:
        with LOG.open("a") as f:
            f.write(line + "\n")
    except OSError:
        pass
    print(line, flush=True)


def load_state() -> dict:
    try:
        return json.loads(STATE.read_text())
    except (OSError, ValueError):
        return {}


def save_state(s: dict) -> None:
    try:
        STATE.write_text(json.dumps(s))
    except OSError:
        pass


def attention(kind: str, text: str, detail: str = "") -> None:
    """Same file the health monitor writes, so one concern has one home."""
    try:
        items = json.loads(ATTENTION.read_text()) if ATTENTION.exists() else []
    except (OSError, ValueError):
        items = []
    if not isinstance(items, list):
        items = []
    now = int(time.time())
    for it in items:
        if isinstance(it, dict) and it.get("kind") == kind and not it.get("cleared"):
            it.update(last_seen=now, count=it.get("count", 1) + 1,
                      text=text, detail=detail)
            break
    else:
        items.append({"kind": kind, "text": text, "detail": detail,
                      "first_seen": now, "last_seen": now, "count": 1,
                      "cleared": False})
    try:
        ATTENTION.write_text(json.dumps(items[-20:], ensure_ascii=False))
    except OSError:
        pass


def clear_attention(kind: str) -> None:
    try:
        items = json.loads(ATTENTION.read_text()) if ATTENTION.exists() else []
    except (OSError, ValueError):
        return
    changed = False
    for it in items:
        if isinstance(it, dict) and it.get("kind") == kind and not it.get("cleared"):
            it["cleared"] = True
            it["cleared_at"] = int(time.time())
            changed = True
    if changed:
        try:
            ATTENTION.write_text(json.dumps(items, ensure_ascii=False))
        except OSError:
            pass


def wan_iface() -> str:
    try:
        for ln in NET_CONF.read_text().splitlines():
            if ln.startswith("WAN_IF="):
                return ln.split("=", 1)[1].strip()
    except OSError:
        pass
    return ""


def measure_mbit(n: int) -> float:
    """Download ~2 MB through the tunnel; 0.0 when nothing arrived."""
    url, rng = SPEED_TARGETS[n % len(SPEED_TARGETS)]
    cmd = ["curl", "-s", "-o", "/dev/null", "-m", "12",
           "-w", "%{size_download} %{time_total}", "--socks5-hostname", active_egress()[2]]
    if rng:
        cmd += ["-r", rng]
    try:
        r = subprocess.run(cmd + [url], capture_output=True, text=True, timeout=20)
        size, secs = r.stdout.split()
        size, secs = float(size), float(secs)
    except Exception:
        return 0.0
    return size * 8 / secs / 1e6 if secs > 0 else 0.0


def adguard_endpoint() -> str:
    """The server address the client last picked -- what a person would change."""
    try:
        r = subprocess.run(["journalctl", "-u", "adguardvpn", "-n", "400", "--no-pager",
                            "-o", "cat", "-g", "Using endpoint"],
                           capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return ""
    for ln in reversed(r.stdout.splitlines()):
        for part in ln.replace(",", " ").split():
            if part.startswith("address="):
                return part.split("=", 1)[1]
    return ""


def check_speed(state: dict) -> None:
    sp = state.setdefault("speed", {})
    now = int(time.time())
    streak = sp.get("slow_streak", 0)
    if not streak and now - sp.get("at", 0) < SPEED_EVERY:
        return
    n = sp.get("n", 0)
    mbit = measure_mbit(n)
    sp.update(at=now, n=n + 1, mbit=round(mbit, 2))
    if mbit >= SLOW_MBIT:
        if streak:
            log("туннель снова быстрый: %.1f Мбит/с" % mbit)
        sp["slow_streak"] = 0
        clear_attention("slow")
        return
    sp["slow_streak"] = streak + 1
    log("туннель медленный: %.2f Мбит/с (замер %d из %d)"
        % (mbit, streak + 1, SLOW_CONFIRM))
    if streak + 1 >= SLOW_CONFIRM:
        ident, label, _ = active_egress()
        if ident == "adguard":
            detail = ("Сервер AdGuard %s. Разные локации AdGuard идут через разные "
                      "серверы — смените локацию на странице «VPN серверы» и "
                      "замерьте снова." % (adguard_endpoint() or "не определён"))
        else:
            detail = ("Выход: %s. Если медленно и дальше, поставьте первым в "
                      "порядке выходов другой и сравните." % label)
        attention("slow", "Туннель работает, но медленно: %.1f Мбит/с" % mbit, detail)


# A tunnel can also be fast and still useless for what it is there for. On Sep
# 29 Claude, ChatGPT, Gemini and Perplexity stopped opening at once while the
# ladder and the speed probe both passed: the sites were refusing the exit, not
# the tunnel failing. Changing the AdGuard location fixed three of them.
#
# Each check below reads a refusal the service states in words, measured from
# the direct path here (Russia is refused by all of them) against the tunnel on
# the same afternoon. A plain request is otherwise met by Cloudflare's bot
# challenge, which a working site answers too, so "403" alone says nothing.
# Perplexity refuses no region it can be asked about this way and is not checked.
SERVICES_EVERY = 1800
SERVICE_CONFIRM = 2
UA = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/140.0 Safari/537.36")
# Google puts its country domain for the caller into the Gemini page; these are
# countries Gemini is not offered in.
GEMINI_REFUSED = {"ru": "Россия", "by": "Беларусь", "cn": "Китай",
                  "com.hk": "Гонконг", "ir": "Иран", "kp": "КНДР",
                  "sy": "Сирия", "cu": "Куба"}
_GEMINI_TLD = re.compile(r'og\.qtm\.[a-z]{2}_[A-Z]{2}\.[^"]+\.O","([a-z.]{2,8})"')


def fetch(url: str, socks: str | None = None) -> tuple[int, dict, str]:
    """One request through the tunnel (the house's egress unless told which),
    redirects not followed; status 0 when nothing came back."""
    cmd = ["curl", "-s", "-m", "15", "-A", UA, "-D", "-", "-o", "-",
           "--socks5-hostname", socks or active_egress()[2], url]
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=25)
    except (OSError, subprocess.SubprocessError):
        return 0, {}, ""
    raw = r.stdout.decode("utf-8", "replace")
    head, _, body = raw.partition("\r\n\r\n")
    lines = head.split("\r\n")
    try:
        status = int(lines[0].split()[1])
    except (IndexError, ValueError):
        return 0, {}, ""
    headers = {}
    for ln in lines[1:]:
        k, sep, v = ln.partition(":")
        if sep:
            headers[k.strip().lower()] = v.strip()
    return status, headers, body


def _claude(status: int, headers: dict, body: str) -> str | None:
    if "unavailable-in-region" in headers.get("location", ""):
        return "недоступен в регионе выхода"
    return None


def _chatgpt(status: int, headers: dict, body: str) -> str | None:
    # A working exit gets the challenge (cf-mitigated); a refused one gets
    # OpenAI's own block page with the same status and no challenge.
    if status == 403 and "cf-mitigated" not in headers:
        return "страница блокировки OpenAI"
    return None


def _openai_api(status: int, headers: dict, body: str) -> str | None:
    if "unsupported_country" in body:
        return "страна выхода не поддерживается"
    return None


def _gemini(status: int, headers: dict, body: str) -> str | None:
    m = _GEMINI_TLD.search(body)
    if m and m.group(1) in GEMINI_REFUSED:
        return "Google относит выход к стране «%s»" % GEMINI_REFUSED[m.group(1)]
    return None


# (name, url, verdict, host whose /cdn-cgi/trace shows the exit it sees)
SERVICE_CHECKS = (
    ("Claude", "https://claude.ai/", _claude, "claude.ai"),
    ("ChatGPT", "https://chatgpt.com/", _chatgpt, "chatgpt.com"),
    ("OpenAI API", "https://api.openai.com/v1/models", _openai_api, None),
    ("Gemini", "https://gemini.google.com/app", _gemini, None),
)


def exit_seen_by(host: str) -> str:
    """The address and country Cloudflare sees for this host. AdGuard does not
    use one exit for everything: on Sep 29 ChatGPT left through a Dallas address
    while the rest of the Atlanta location left through Atlanta."""
    status, _, body = fetch("https://%s/cdn-cgi/trace" % host)
    kv = dict(ln.split("=", 1) for ln in body.splitlines() if "=" in ln)
    if status != 200 or "ip" not in kv:
        return ""
    return "%s (%s)" % (kv["ip"], kv.get("loc", "?"))


def refused_services(via: dict | None = None) -> dict:
    """Services refusing their egress. `via` collects, per service, the label
    of an egress other than the house's that it was checked through."""
    refused, answered = {}, False
    house = active_egress()[0]
    for name, url, verdict, _ in SERVICE_CHECKS:
        ident, label, socks = egress_for(url.split("/")[2])
        if via is not None and ident != house:
            via[name] = label
        status, headers, body = fetch(url, socks)
        if not status:
            refused[name] = "не отвечает"
            continue
        answered = True
        why = verdict(status, headers, body)
        if why:
            refused[name] = why
    # Nothing answered at all: that is the tunnel, and the ladder's to judge.
    return refused if answered else {}


def check_services(state: dict) -> None:
    sv = state.setdefault("services", {})
    now = int(time.time())
    streak = sv.get("streak", 0)
    if not streak and now - sv.get("at", 0) < SERVICES_EVERY:
        return
    via: dict = {}
    refused = refused_services(via)
    sv["at"] = now
    if not refused:
        if streak:
            log("сервисы снова принимают выход")
        sv["streak"] = 0
        clear_attention("services")
        return
    sv["streak"] = streak + 1
    listed = ", ".join("%s — %s" % (n, why + (" (выход «%s»)" % via[n] if n in via else ""))
                       for n, why in refused.items())
    log("сервисы отказывают через туннель: %s (замер %d из %d)"
        % (listed, streak + 1, SERVICE_CONFIRM))
    if streak + 1 < SERVICE_CONFIRM:
        return
    common = exit_seen_by("www.cloudflare.com")
    own = []
    for name, _, _, host in SERVICE_CHECKS:
        if name in refused and host:
            seen = exit_seen_by(host)
            if seen and seen != common:
                own.append("%s выходит через %s" % (name, seen))
    ident, label, _ = active_egress()
    if ident == "adguard":
        detail = ("Выход локации AdGuard: %s. Смените локацию на странице "
                  "«VPN серверы»." % (common or "не определён"))
    else:
        detail = ("Выход: %s, адрес %s. Попробуйте поставить первым другой "
                  "выход." % (label, common or "не определён"))
    if own and ident == "adguard":
        detail += (" У части сервисов у AdGuard свой выход, смена локации его "
                   "может не затронуть: %s." % "; ".join(own))
    attention("services", "Через туннель не открываются: %s" % listed, detail)


def adguard_settling(grace: float = GRACE_SEC) -> str | None:
    """
    Why AdGuard should be left alone for now, or None when nothing says so.

    Starting or stopping, or up for less than `grace` seconds: a restart then
    interrupts a start in progress. systemd's monotonic clock is compared with
    ours rather than wall time, because the gateway's clock is wrong at boot
    until NTP sets it. Anything unreadable gives None, so a broken systemctl
    can only bring back the old behaviour, never stop the restarts.
    """
    try:
        r = subprocess.run(["systemctl", "show", "adguardvpn", "-p", "ActiveState",
                            "-p", "ActiveEnterTimestampMonotonic"],
                           capture_output=True, text=True, timeout=10)
        kv = dict(ln.split("=", 1) for ln in r.stdout.splitlines() if "=" in ln)
    except Exception:
        return None
    state = kv.get("ActiveState", "")
    if state in ("activating", "deactivating", "reloading"):
        return "служба в состоянии %s" % state
    if state != "active":
        return None
    try:
        since = int(kv.get("ActiveEnterTimestampMonotonic", "0")) / 1e6
    except ValueError:
        return None
    if since <= 0:
        return None
    age = time.monotonic() - since
    if 0 <= age < grace:
        return "запущен %d с назад, даю подключиться" % age
    return None


def egress_concern(d: dict, why: str) -> tuple[str, str]:
    """
    (text, detail) for the overview when AdGuard stays down after the restarts.

    The ladder and the restarts are AdGuard's, but AdGuard is not always what
    carries the house. On 2026-11-18 it was third in the order behind
    AmneziaWG, the house was unaffected for five hours, and the overview said
    "Туннель не поднимается" as if everything were cut off.
    """
    ident, label, _ = active_egress()
    stopped = "Автоматические перезапуски прекращены — %s" % why
    if ident == "adguard":
        return "Туннель не поднимается: %s" % d["summary"], stopped
    return ("Резервный выход AdGuard VPN не отвечает: %s" % d["summary"],
            "Дом идёт через %s, на него это не влияет. %s" % (label, stopped))


# TrustTunnel's client sends nothing while idle -- no keepalive for HTTP/2 or
# TCP, and its health check runs only when traffic flows. An idle connection to
# Riga is forgotten somewhere on the way (the provider's CGNAT, most likely)
# after 15-25 minutes, while both ends would keep it for days; the first
# request after that hangs until a health check times out, and the client
# reconnects. On 2026-12-09 a request every four minutes kept it up for two
# hours without one reconnect, where it had dropped every 10-30 minutes idle.
# The driver says how often (health.keepalive); this runs once a minute, so a
# poke is due one run early, which keeps every gap within the interval.
KEEPALIVE_URL = "https://www.google.com/generate_204"
KEEPALIVE_SLACK = 60


def poke(socks: str) -> bool:
    """One small request through the egress. True when it was answered."""
    cmd = ["curl", "-s", "-o", "/dev/null", "-m", "15", "-w", "%{http_code}",
           "--socks5-hostname", socks, KEEPALIVE_URL]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.SubprocessError):
        return False
    return r.stdout.strip() not in ("", "000")


def keep_alive(state: dict, now: float | None = None) -> None:
    """Poke every switched-on egress whose driver asks for it, when due."""
    now = time.time() if now is None else now
    try:
        import egresses as eg
        s = json.loads(SETTINGS.read_text())
        due = []
        for ident in eg.candidates(s):
            every = eg.keepalive(ident)
            last = state.get("keepalive", {}).get(ident, 0)
            if every and now - last >= every - KEEPALIVE_SLACK:
                due.append((ident, "%s:%s" % eg.socks(s, ident)))
    except Exception:
        return
    for ident, socks in due:
        # Counted done either way: a dead egress is the ladder's and the
        # health monitor's to report, not a reason to poke it every minute.
        state.setdefault("keepalive", {})[ident] = now
        if not poke(socks):
            log("keepalive через %s (%s) не прошёл" % (ident, socks))


def main() -> int:
    state = load_state()
    try:
        keep_alive(state)
    except Exception as e:                       # never in the way of the rest
        log("keepalive упал (не фатально): %s" % e)
    save_state(state)
    wan = wan_iface()
    if not wan:
        log("WAN-интерфейс не настроен — проверять нечего")
        return 0

    d = dg.ladder(wan)

    if d["healthy"]:
        if state.get("remedies", {}).get(REMEDY):
            log("выход снова работает — счётчик попыток сброшен")
        dg.clear_remedy(state, REMEDY)
        # Both of the watchdog's own concerns end here. Clearing only "egress"
        # left a provider outage on the overview for days after it was over.
        for kind in OWN_KINDS:
            clear_attention(kind)
        check_speed(state)
        check_services(state)
        save_state(state)
        return 0

    allowed, why = dg.remedy_allowed(state, REMEDY, d,
                                     max_attempts=MAX_ATTEMPTS,
                                     window_sec=WINDOW_SEC)
    if not allowed:
        # The two reasons read very differently to a person, and both are more
        # useful than another restart.
        log("НЕ перезапускаю adguardvpn: %s | состояние: %s" % (why, d["summary"]))
        # The diagnosis can move from one side to the other mid-outage; the
        # concern it no longer supports goes, so only the current one shows.
        if d.get("fixable_here"):
            clear_attention("uplink")
            text, detail = egress_concern(d, why)
            attention("egress", text, detail)
        else:
            clear_attention("egress")
            attention("uplink",
                      "Связь нарушена выше туннеля: %s" % d["summary"],
                      "Это не чинится на шлюзе (%s). Перезапуск туннеля "
                      "не поможет и не выполняется." % (d.get("owner") or "—"))
        return 0

    # Not an attempt: nothing was done, so nothing is counted.
    settling = adguard_settling()
    if settling:
        log("пока не трогаю adguardvpn: %s | состояние: %s" % (settling, d["summary"]))
        return 0

    log("перезапускаю adguardvpn — %s | состояние: %s" % (why, d["summary"]))
    dg.record_remedy(state, REMEDY, window_sec=WINDOW_SEC,
                     max_attempts=MAX_ATTEMPTS)
    save_state(state)
    subprocess.run(["systemctl", "restart", "adguardvpn"],
                   capture_output=True, timeout=60)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:                       # never let the timer unit fail
        log("сторож упал (не фатально): %s" % e)
        sys.exit(0)
