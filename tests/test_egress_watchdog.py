"""
Tests for what the egress watchdog leaves on the overview.
Run:  python -m pytest tests/ -v
"""
import json
import sys

import pytest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src" / "scripts"))

import egress_watchdog as wd  # noqa: E402


UPLINK_DOWN = {"healthy": False, "fixable_here": False, "owner": "снаружи",
               "summary": "Путь в интернет — TCP наружу не проходит"}
TUNNEL_DOWN = {"healthy": False, "fixable_here": True, "owner": "на шлюзе",
               "summary": "Туннель несёт трафик — туннель молчит"}
HEALTHY = {"healthy": True, "summary": "всё в порядке"}
REAL_FETCH = wd.fetch


@pytest.fixture(autouse=True)
def services_answer(monkeypatch):
    """No test reaches the network; the services accept the exit unless a
    test says otherwise."""
    monkeypatch.setattr(wd, "fetch", lambda url, socks=None: (200, {}, ""))


class TestWatchdogAttention:
    def _run(self, monkeypatch, tmp_path, ladders):
        wd.ATTENTION = tmp_path / "attention.json"
        wd.STATE = tmp_path / "state.json"
        wd.LOG = tmp_path / "agwatch.log"
        monkeypatch.setattr(wd, "wan_iface", lambda: "wan0")
        # Restarts are exhausted, so every failure ends in an attention item.
        monkeypatch.setattr(wd.dg, "remedy_allowed",
                            lambda *a, **k: (False, "лимит попыток исчерпан"))
        restarts = []
        monkeypatch.setattr(wd.subprocess, "run",
                            lambda *a, **k: restarts.append(a))
        monkeypatch.setattr(wd, "measure_mbit", lambda n: 50.0)
        for d in ladders:
            monkeypatch.setattr(wd.dg, "ladder", lambda wan, d=d: d)
            assert wd.main() == 0
        assert restarts == []

    def _active(self):
        items = json.loads(wd.ATTENTION.read_text())
        return sorted(i["kind"] for i in items if not i.get("cleared"))

    def test_provider_outage_is_cleared_when_the_tunnel_works_again(
            self, monkeypatch, tmp_path):
        # 21 September: the uplink item outlived the outage by three days.
        self._run(monkeypatch, tmp_path, [UPLINK_DOWN, UPLINK_DOWN, HEALTHY])
        assert self._active() == []

    def test_tunnel_failure_is_still_cleared_on_recovery(
            self, monkeypatch, tmp_path):
        self._run(monkeypatch, tmp_path, [TUNNEL_DOWN, HEALTHY])
        assert self._active() == []

    def test_outage_shows_while_it_lasts(self, monkeypatch, tmp_path):
        self._run(monkeypatch, tmp_path, [UPLINK_DOWN, UPLINK_DOWN])
        items = json.loads(wd.ATTENTION.read_text())
        assert [(i["kind"], i["count"]) for i in items] == [("uplink", 2)]

    def test_only_the_current_side_is_shown(self, monkeypatch, tmp_path):
        # Provider comes back but the tunnel stays down: the item blaming the
        # provider would now be wrong.
        self._run(monkeypatch, tmp_path, [UPLINK_DOWN, TUNNEL_DOWN])
        assert self._active() == ["egress"]
        self._run(monkeypatch, tmp_path, [UPLINK_DOWN])
        assert self._active() == ["uplink"]

    def test_other_writers_items_are_left_alone(self, monkeypatch, tmp_path):
        wd.ATTENTION = tmp_path / "attention.json"
        wd.ATTENTION.write_text(json.dumps([
            {"kind": "assumption", "text": "t", "first_seen": 1,
             "last_seen": 1, "count": 1, "cleared": False}]))
        self._run(monkeypatch, tmp_path, [UPLINK_DOWN, HEALTHY])
        assert self._active() == ["assumption"]


class TestRestartsStop:
    """2026-11-18: five hours of a dead AdGuard, 30 restarts, house unaffected."""

    def _setup(self, monkeypatch, tmp_path, active):
        wd.ATTENTION = tmp_path / "attention.json"
        wd.STATE = tmp_path / "state.json"
        wd.LOG = tmp_path / "agwatch.log"
        monkeypatch.setattr(wd, "wan_iface", lambda: "wan0")
        monkeypatch.setattr(wd.dg, "ladder", lambda wan: TUNNEL_DOWN)
        monkeypatch.setattr(wd, "active_egress", lambda: active)
        restarts = []
        monkeypatch.setattr(wd.subprocess, "run",
                            lambda *a, **k: restarts.append(a))
        clock = [1_000_000.0]
        monkeypatch.setattr(wd.dg.time, "time", lambda: clock[0])
        monkeypatch.setattr(wd, "adguard_settling", lambda: None)
        return restarts, clock

    def test_a_client_still_connecting_is_left_alone(self, monkeypatch, tmp_path):
        # 2026-11-18, the 1.8.3 update: checked 12 s into a start, restarted.
        restarts, clock = self._setup(
            monkeypatch, tmp_path, ("amnezia", "AmneziaWG", "192.168.244.6:1083"))
        monkeypatch.setattr(wd, "adguard_settling",
                            lambda: "запущен 12 с назад, даю подключиться")
        for _ in range(3):
            assert wd.main() == 0
        assert restarts == []
        state = json.loads(wd.STATE.read_text()) if wd.STATE.exists() else {}
        assert not state.get("remedies", {}).get(wd.REMEDY), "a wait was counted as an attempt"
        assert "пока не трогаю adguardvpn" in wd.LOG.read_text()

    def test_a_client_that_never_connects_still_gets_three_restarts_spaced_out(
            self, monkeypatch, tmp_path):
        restarts, clock = self._setup(
            monkeypatch, tmp_path, ("adguard", "AdGuard VPN", "127.0.0.1:1081"))
        started = [clock[0] - 3600]
        times = []

        def run(*a, **k):
            restarts.append(a)
            times.append(clock[0])
            started[0] = clock[0]
        monkeypatch.setattr(wd.subprocess, "run", run)
        monkeypatch.setattr(wd, "adguard_settling",
                            lambda: "молод" if clock[0] - started[0] < wd.GRACE_SEC else None)
        for _ in range(300):
            assert wd.main() == 0
            clock[0] += 60
        assert len(restarts) == 3
        assert all(b - a >= wd.GRACE_SEC for a, b in zip(times, times[1:]))
        item = json.loads(wd.ATTENTION.read_text())[0]
        assert item["text"].startswith("Туннель не поднимается")


    def test_a_five_hour_outage_gets_three_restarts(self, monkeypatch, tmp_path):
        restarts, clock = self._setup(
            monkeypatch, tmp_path, ("adguard", "AdGuard VPN", "127.0.0.1:1081"))
        for _ in range(300):
            assert wd.main() == 0
            clock[0] += 60
        assert len(restarts) == 3
        item = json.loads(wd.ATTENTION.read_text())[0]
        assert item["text"].startswith("Туннель не поднимается")

    def test_a_dead_reserve_is_not_reported_as_the_house_cut_off(
            self, monkeypatch, tmp_path):
        restarts, clock = self._setup(
            monkeypatch, tmp_path,
            ("amnezia", "AmneziaWG (свой каскад)", "192.168.244.6:1083"))
        for _ in range(5):
            wd.main()
            clock[0] += 60
        items = json.loads(wd.ATTENTION.read_text())
        assert [i["kind"] for i in items] == ["egress"]
        assert items[0]["text"].startswith("Резервный выход AdGuard VPN не отвечает")
        assert "Дом идёт через AmneziaWG" in items[0]["detail"]
        assert "Туннель не поднимается" not in items[0]["text"]


class TestSettling:
    def _show(self, monkeypatch, out, now=1000.0):
        class R:
            stdout = out
        monkeypatch.setattr(wd.subprocess, "run", lambda *a, **k: R)
        monkeypatch.setattr(wd.time, "monotonic", lambda: now)
        return wd.adguard_settling()

    @pytest.mark.parametrize("state", ["activating", "deactivating"])
    def test_a_start_or_stop_in_progress_is_settling(self, monkeypatch, state):
        assert self._show(monkeypatch, "ActiveState=%s\nActiveEnterTimestampMonotonic=0\n" % state)

    def test_up_for_twenty_seconds_is_settling(self, monkeypatch):
        why = self._show(monkeypatch, "ActiveState=active\nActiveEnterTimestampMonotonic=980000000\n")
        assert why and "20 с" in why

    def test_up_for_five_minutes_is_not(self, monkeypatch):
        assert self._show(monkeypatch, "ActiveState=active\nActiveEnterTimestampMonotonic=700000000\n") is None

    @pytest.mark.parametrize("out", ["ActiveState=failed\n", "ActiveState=inactive\n",
                                     "", "garbage", "ActiveState=active\nActiveEnterTimestampMonotonic=x\n"])
    def test_dead_or_unreadable_does_not_hold_restarts_back(self, monkeypatch, out):
        assert self._show(monkeypatch, out) is None

    def test_systemctl_failing_does_not_hold_restarts_back(self, monkeypatch):
        def boom(*a, **k):
            raise OSError("no systemctl")
        monkeypatch.setattr(wd.subprocess, "run", boom)
        assert wd.adguard_settling() is None


class TestSlowTunnel:
    """25 September: the ladder said healthy while the whole house got 1 Mbit/s."""

    def _run(self, monkeypatch, tmp_path, speeds, gap=60):
        wd.ATTENTION = tmp_path / "attention.json"
        wd.STATE = tmp_path / "state.json"
        wd.LOG = tmp_path / "agwatch.log"
        monkeypatch.setattr(wd, "wan_iface", lambda: "wan0")
        monkeypatch.setattr(wd.dg, "ladder", lambda wan: HEALTHY)
        monkeypatch.setattr(wd, "adguard_endpoint", lambda: "134.195.11.231")
        feed = list(speeds)
        probes = []

        def measure(n):
            probes.append(n)
            return feed.pop(0)
        monkeypatch.setattr(wd, "measure_mbit", measure)
        clock = [1_000_000]
        monkeypatch.setattr(wd.time, "time", lambda: clock[0])
        runs = 0
        while feed:
            assert wd.main() == 0
            clock[0] += gap
            runs += 1
            assert runs < 100, "measurements never ran"
        return probes

    def _active(self):
        if not wd.ATTENTION.exists():
            return []
        return [i for i in json.loads(wd.ATTENTION.read_text()) if not i.get("cleared")]

    def test_two_slow_samples_raise_a_notice_naming_the_server(
            self, monkeypatch, tmp_path):
        self._run(monkeypatch, tmp_path, [0.3, 0.4])
        [item] = self._active()
        assert item["kind"] == "slow"
        assert "0.4" in item["text"] and "134.195.11.231" in item["detail"]

    def test_one_slow_sample_is_confirmed_a_minute_later_not_announced(
            self, monkeypatch, tmp_path):
        probes = self._run(monkeypatch, tmp_path, [0.3, 15.0])
        assert self._active() == []
        # the confirmation came on the next run and used the other host
        assert probes == [0, 1]

    def test_fast_tunnel_is_measured_every_fifteen_minutes_only(
            self, monkeypatch, tmp_path):
        # 31 one-minute runs with a fast tunnel: at 0, 15 and 30 minutes.
        wd.STATE = tmp_path / "state.json"
        speeds = [20.0] * 3
        probes = []
        monkeypatch.setattr(wd, "measure_mbit", lambda n: probes.append(n) or speeds[0])
        monkeypatch.setattr(wd, "wan_iface", lambda: "wan0")
        monkeypatch.setattr(wd.dg, "ladder", lambda wan: HEALTHY)
        wd.ATTENTION = tmp_path / "attention.json"
        wd.LOG = tmp_path / "agwatch.log"
        clock = [1_000_000]
        monkeypatch.setattr(wd.time, "time", lambda: clock[0])
        for _ in range(31):
            wd.main()
            clock[0] += 60
        assert len(probes) == 3

    def test_recovery_clears_the_notice(self, monkeypatch, tmp_path):
        self._run(monkeypatch, tmp_path, [0.3, 0.4, 0.2, 14.0])
        assert self._active() == []

    def test_a_broken_tunnel_is_not_measured(self, monkeypatch, tmp_path):
        wd.ATTENTION = tmp_path / "attention.json"
        wd.STATE = tmp_path / "state.json"
        wd.LOG = tmp_path / "agwatch.log"
        monkeypatch.setattr(wd, "wan_iface", lambda: "wan0")
        monkeypatch.setattr(wd.dg, "ladder", lambda wan: TUNNEL_DOWN)
        monkeypatch.setattr(wd.dg, "remedy_allowed",
                            lambda *a, **k: (False, "лимит"))
        monkeypatch.setattr(wd, "measure_mbit",
                            lambda n: pytest.fail("measured a dead tunnel"))
        assert wd.main() == 0


# Responses recorded on 2026-09-29: the direct path (Russia) against the tunnel.
CHALLENGE = (403, {"cf-mitigated": "challenge", "server": "cloudflare"}, "<title>Just a moment...</title>")
GEMINI_PAGE = '<script>x("og.qtm.en_US.Z_h7KLOcZhU.2019.O","%s")</script>'
ACCEPTED = {
    "https://claude.ai/": CHALLENGE,
    "https://chatgpt.com/": CHALLENGE,
    "https://api.openai.com/v1/models": (401, {}, '{"error":{"message":"Missing bearer authentication in header"}}'),
    "https://gemini.google.com/app": (200, {}, GEMINI_PAGE % "com"),
}
REFUSED = {
    "https://claude.ai/": (302, {"location": "https://claude.com/app-unavailable-in-region"}, ""),
    "https://chatgpt.com/": (403, {"server": "cloudflare"}, '<div class="blocked-icon"></div>'),
    "https://api.openai.com/v1/models": (403, {}, '{"error":{"code":"unsupported_country_region_territory"}}'),
    "https://gemini.google.com/app": (200, {}, GEMINI_PAGE % "ru"),
}
TRACE = {
    "https://www.cloudflare.com/cdn-cgi/trace": "ip=149.88.29.83\nloc=US\n",
    "https://claude.ai/cdn-cgi/trace": "ip=149.88.29.83\nloc=US\n",
    "https://chatgpt.com/cdn-cgi/trace": "ip=170.75.255.169\nloc=US\n",
}


class TestServiceRefusals:
    """29 September: four services refused the exit while the tunnel was fast."""

    def _run(self, monkeypatch, tmp_path, answers, gap=60):
        wd.ATTENTION = tmp_path / "attention.json"
        wd.STATE = tmp_path / "state.json"
        wd.LOG = tmp_path / "agwatch.log"
        monkeypatch.setattr(wd, "wan_iface", lambda: "wan0")
        monkeypatch.setattr(wd.dg, "ladder", lambda wan: HEALTHY)
        monkeypatch.setattr(wd, "measure_mbit", lambda n: 50.0)
        feed = list(answers)
        asked = []
        current = [None]

        def fetch(url, socks=None):
            asked.append(url)
            if url.endswith("/cdn-cgi/trace"):
                return (200, {}, TRACE[url]) if url in TRACE else (0, {}, "")
            return current[0](url)
        monkeypatch.setattr(wd, "fetch", fetch)
        clock = [1_000_000]
        monkeypatch.setattr(wd.time, "time", lambda: clock[0])
        for answer in feed:
            current[0] = answer
            assert wd.main() == 0
            clock[0] += gap
        return asked

    def _active(self):
        if not wd.ATTENTION.exists():
            return []
        return [i for i in json.loads(wd.ATTENTION.read_text()) if not i.get("cleared")]

    @pytest.mark.parametrize("url", sorted(REFUSED))
    def test_each_verdict_tells_refusal_from_challenge(self, url):
        verdict = next(v for _, u, v, _ in wd.SERVICE_CHECKS if u == url)
        assert verdict(*REFUSED[url])
        assert verdict(*ACCEPTED[url]) is None

    def test_gemini_page_without_the_marker_is_not_a_refusal(self):
        assert wd._gemini(200, {}, "<html>changed layout</html>") is None

    def test_two_refusals_raise_a_notice_naming_services_and_exits(
            self, monkeypatch, tmp_path):
        both = lambda url: REFUSED[url] if "chatgpt" in url or "claude" in url else ACCEPTED[url]
        self._run(monkeypatch, tmp_path, [both, both])
        [item] = self._active()
        assert item["kind"] == "services"
        assert "Claude" in item["text"] and "ChatGPT" in item["text"]
        assert "Gemini" not in item["text"]
        assert "149.88.29.83" in item["detail"]
        # ChatGPT has an exit of its own; Claude shares the location's.
        assert "ChatGPT выходит через 170.75.255.169" in item["detail"]
        assert "Claude выходит" not in item["detail"]

    def test_one_refusal_is_confirmed_a_minute_later_not_announced(
            self, monkeypatch, tmp_path):
        asked = self._run(monkeypatch, tmp_path,
                          [REFUSED.__getitem__, ACCEPTED.__getitem__])
        assert self._active() == []
        assert asked.count("https://claude.ai/") == 2

    def test_recovery_clears_the_notice(self, monkeypatch, tmp_path):
        self._run(monkeypatch, tmp_path,
                  [REFUSED.__getitem__, REFUSED.__getitem__, ACCEPTED.__getitem__])
        assert self._active() == []

    def test_accepted_exit_is_checked_every_half_hour_only(
            self, monkeypatch, tmp_path):
        asked = self._run(monkeypatch, tmp_path, [ACCEPTED.__getitem__] * 61)
        assert asked.count("https://claude.ai/") == 3

    def test_silence_everywhere_is_left_to_the_ladder(self, monkeypatch, tmp_path):
        self._run(monkeypatch, tmp_path, [lambda url: (0, {}, "")] * 2)
        assert self._active() == []

    def test_one_silent_service_among_answering_ones_is_reported(
            self, monkeypatch, tmp_path):
        quiet = lambda url: (0, {}, "") if "gemini" in url else ACCEPTED[url]
        self._run(monkeypatch, tmp_path, [quiet, quiet])
        [item] = self._active()
        assert "Gemini — не отвечает" in item["text"]

    def test_a_broken_tunnel_is_not_checked(self, monkeypatch, tmp_path):
        wd.ATTENTION = tmp_path / "attention.json"
        wd.STATE = tmp_path / "state.json"
        wd.LOG = tmp_path / "agwatch.log"
        monkeypatch.setattr(wd, "wan_iface", lambda: "wan0")
        monkeypatch.setattr(wd.dg, "ladder", lambda wan: TUNNEL_DOWN)
        monkeypatch.setattr(wd.dg, "remedy_allowed", lambda *a, **k: (False, "лимит"))
        monkeypatch.setattr(wd, "fetch", lambda url: pytest.fail("checked a dead tunnel"))
        assert wd.main() == 0


class TestFetch:
    def test_status_headers_and_body_are_split(self, monkeypatch):
        from types import SimpleNamespace
        raw = (b"HTTP/2 302 \r\nLocation: https://claude.com/app-unavailable-in-region\r\n"
               b"server: cloudflare\r\n\r\n<html>302</html>")
        monkeypatch.setattr(wd.subprocess, "run",
                            lambda *a, **k: SimpleNamespace(stdout=raw, returncode=0))
        status, headers, body = REAL_FETCH("https://claude.ai/")
        assert status == 302 and body == "<html>302</html>"
        assert headers["location"].endswith("app-unavailable-in-region")

    def test_nothing_back_is_status_zero(self, monkeypatch):
        from types import SimpleNamespace
        monkeypatch.setattr(wd.subprocess, "run",
                            lambda *a, **k: SimpleNamespace(stdout=b"", returncode=28))
        assert REAL_FETCH("https://claude.ai/") == (0, {}, "")


class TestMeasuresTheActiveEgress:
    """From 2.26 the house may ride the own cascade; the checks follow it."""

    def test_active_egress_is_read_from_settings(self, tmp_path, monkeypatch):
        f = tmp_path / "settings.json"
        f.write_text(json.dumps({"adguard": {"enabled": True},
                                 "egresses": {"amnezia": {"enabled": True}},
                                 "egress_order": ["amnezia", "adguard", "trusttunnel", "fptn"]}))
        monkeypatch.setattr(wd, "SETTINGS", f)
        monkeypatch.setattr(wd, "BASE", tmp_path)
        import egresses
        monkeypatch.setattr(egresses, "configured", lambda ident, base=None: True)
        assert wd.active_egress() == ("amnezia", "AmneziaWG (свой каскад)", "192.168.244.6:1083")

    def test_unreadable_settings_fall_back_to_adguard(self, tmp_path, monkeypatch):
        monkeypatch.setattr(wd, "SETTINGS", tmp_path / "missing.json")
        assert wd.active_egress() == ("adguard", "AdGuard VPN", "127.0.0.1:1081")

    def test_slow_cascade_notice_names_it_not_adguard(self, monkeypatch, tmp_path):
        monkeypatch.setattr(wd, "active_egress",
                            lambda: ("amnezia", "AmneziaWG (свой каскад)", "192.168.244.6:1083"))
        monkeypatch.setattr(wd, "adguard_endpoint",
                            lambda: pytest.fail("asked AdGuard about a cascade egress"))
        TestSlowTunnel()._run(monkeypatch, tmp_path, [0.3, 0.4])
        [item] = [i for i in json.loads(wd.ATTENTION.read_text()) if not i.get("cleared")]
        assert "AmneziaWG" in item["detail"] and "AdGuard" not in item["detail"]


class TestServiceEgress:
    """A service pinned to an egress is checked through it (2.32)."""
    def _settings(self, tmp_path, monkeypatch, route, warp_on=True):
        s = {"profile": "all_except_ru", "egress_order": ["amnezia", "adguard"],
             "adguard": {"enabled": True},
             "egresses": {"amnezia": {"enabled": True}, "warp": {"enabled": warp_on}},
             "profile_overrides": {"all_except_ru": {"custom_rules": [
                 {"kind": "domain", "value": "google.com", "route": route}]}}}
        p = tmp_path / "settings.json"
        p.write_text(json.dumps(s))
        monkeypatch.setattr(wd, "SETTINGS", p)
        import egresses
        monkeypatch.setattr(egresses, "configured", lambda ident, base=None: True)

    def test_pinned_service_uses_its_egress(self, tmp_path, monkeypatch):
        self._settings(tmp_path, monkeypatch, "egress:warp")
        assert wd.egress_for("gemini.google.com")[2] == "192.168.244.6:1086"
        assert wd.egress_for("claude.ai")[2] == "192.168.244.6:1083"     # the house's

    def test_a_pin_to_a_switched_off_egress_falls_back(self, tmp_path, monkeypatch):
        self._settings(tmp_path, monkeypatch, "egress:warp", warp_on=False)
        assert wd.egress_for("gemini.google.com")[0] == "amnezia"

    def test_refusal_names_the_egress_it_was_checked_through(self, tmp_path, monkeypatch):
        self._settings(tmp_path, monkeypatch, "egress:warp")
        seen = {}
        monkeypatch.setattr(wd, "fetch", lambda url, socks=None: seen.setdefault(url, socks) and (200, {}, ""))
        via = {}
        wd.refused_services(via)
        assert seen["https://gemini.google.com/app"] == "192.168.244.6:1086"
        assert via == {"Gemini": "Cloudflare WARP (через каскад)"}


class TestKeepalive:
    """
    TrustTunnel's client sends nothing while idle, and an idle connection to
    Riga is forgotten on the way after 15-25 minutes; the first request after
    that hangs until a health check times out. A request every four minutes
    kept it up for two hours without one reconnect (2026-12-09).
    """
    def _settings(self, tmp_path, monkeypatch, tt_on=True):
        p = tmp_path / "settings.json"
        p.write_text(json.dumps({"egress_order": ["amnezia", "trusttunnel"],
                                 "egresses": {"amnezia": {"enabled": True},
                                              "trusttunnel": {"enabled": tt_on}}}))
        monkeypatch.setattr(wd, "SETTINGS", p)
        wd.LOG = tmp_path / "agwatch.log"
        import egresses
        monkeypatch.setattr(egresses, "configured", lambda ident, base=None: True)
        monkeypatch.setattr(egresses, "keepalive",
                            lambda ident: 240 if ident == "trusttunnel" else None)
        poked = []
        monkeypatch.setattr(wd, "poke", lambda socks: poked.append(socks) or True)
        return egresses, poked

    def test_only_an_egress_that_asks_for_it_is_kept_alive(self, tmp_path, monkeypatch):
        eg, poked = self._settings(tmp_path, monkeypatch)
        state = {}
        wd.keep_alive(state, now=1000.0)
        tt = "%s:%s" % eg.socks(json.loads(wd.SETTINGS.read_text()), "trusttunnel")
        assert poked == [tt]
        assert state["keepalive"] == {"trusttunnel": 1000.0}

    def test_not_again_before_its_interval(self, tmp_path, monkeypatch):
        _, poked = self._settings(tmp_path, monkeypatch)
        state = {}
        # The watchdog runs once a minute: a poke is due once the next run
        # would come too late, so the gaps stay within the interval.
        for now in (1000.0, 1060.0, 1120.0, 1180.0, 1240.0, 1300.0, 1360.0):
            wd.keep_alive(state, now=now)
        assert len(poked) == 3                      # at 1000, 1180 and 1360

    def test_a_switched_off_egress_is_left_alone(self, tmp_path, monkeypatch):
        _, poked = self._settings(tmp_path, monkeypatch, tt_on=False)
        wd.keep_alive({}, now=1000.0)
        assert poked == []

    def test_a_failed_poke_is_logged_and_not_retried_at_once(self, tmp_path, monkeypatch):
        _, _ = self._settings(tmp_path, monkeypatch)
        poked = []
        monkeypatch.setattr(wd, "poke", lambda socks: poked.append(socks) and False)
        state = {}
        wd.keep_alive(state, now=1000.0)
        wd.keep_alive(state, now=1060.0)
        assert len(poked) == 1
        assert "trusttunnel" in wd.LOG.read_text()

    def test_unreadable_settings_poke_nothing(self, tmp_path, monkeypatch):
        monkeypatch.setattr(wd, "SETTINGS", tmp_path / "missing.json")
        monkeypatch.setattr(wd, "poke", lambda socks: pytest.fail("poked"))
        wd.keep_alive({}, now=1000.0)

    def test_main_keeps_alive_even_when_the_ladder_fails(self, tmp_path, monkeypatch):
        wd.STATE = tmp_path / "state.json"
        wd.ATTENTION = tmp_path / "attention.json"
        wd.LOG = tmp_path / "agwatch.log"
        monkeypatch.setattr(wd, "wan_iface", lambda: "wan0")
        monkeypatch.setattr(wd.dg, "ladder", lambda wan: UPLINK_DOWN)
        monkeypatch.setattr(wd.dg, "remedy_allowed", lambda *a, **k: (False, "x"))
        calls = []
        monkeypatch.setattr(wd, "keep_alive", lambda state, now=None: calls.append(1))
        assert wd.main() == 0
        assert calls == [1]

    def test_a_keepalive_that_raises_does_not_stop_the_watchdog(self, tmp_path, monkeypatch):
        wd.STATE = tmp_path / "state.json"
        wd.ATTENTION = tmp_path / "attention.json"
        wd.LOG = tmp_path / "agwatch.log"
        monkeypatch.setattr(wd, "wan_iface", lambda: "wan0")
        monkeypatch.setattr(wd.dg, "ladder", lambda wan: HEALTHY)
        monkeypatch.setattr(wd, "measure_mbit", lambda n: 50.0)
        monkeypatch.setattr(wd, "keep_alive", lambda state, now=None: 1 / 0)
        assert wd.main() == 0
        assert json.loads(wd.STATE.read_text()) is not None
