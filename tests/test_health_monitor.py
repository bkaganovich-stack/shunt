"""
Tests for the health monitor's neighbour check.
Run:  python -m pytest tests/ -v
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src" / "scripts"))

import socket  # noqa: E402
import health_monitor as hm  # noqa: E402


class TestNeighbourToWatch:
    def _leases(self, tmp_path, text):
        f = tmp_path / "dnsmasq.leases"
        f.write_text(text)
        hm.LEASES = f
        return f

    def test_loop_watches_the_upstream_router(self):
        assert hm.neighbour_to_watch("loop", "192.168.50.2") == hm.LOOP_ROUTER

    def test_inline_watches_whoever_took_a_lease_from_us(self, tmp_path):
        self._leases(tmp_path,
                     "1789000000 aa:bb:cc:dd:ee:ff 192.168.100.45 router *\n")
        assert hm.neighbour_to_watch("inline", "192.168.100.1") == "192.168.100.45"

    def test_inline_ignores_leases_outside_our_own_subnet(self, tmp_path):
        # The management AP hands out leases too; watching one of those would
        # report the LAN healthy while the LAN is down.
        self._leases(tmp_path,
                     "1789000000 aa:bb:cc:dd:ee:01 192.168.99.7 phone *\n"
                     "1789000100 aa:bb:cc:dd:ee:02 192.168.100.45 router *\n")
        assert hm.neighbour_to_watch("inline", "192.168.100.1") == "192.168.100.45"

    def test_inline_takes_the_newest_of_several(self, tmp_path):
        self._leases(tmp_path,
                     "1789000000 aa:bb:cc:dd:ee:01 192.168.100.20 old *\n"
                     "1789009999 aa:bb:cc:dd:ee:02 192.168.100.45 new *\n")
        assert hm.neighbour_to_watch("inline", "192.168.100.1") == "192.168.100.45"

    def test_nothing_to_watch_is_not_a_warning(self, tmp_path):
        # The whole point of the change: an address nobody expects to answer
        # must produce silence, not a warning every minute for days.
        self._leases(tmp_path, "")
        assert hm.neighbour_to_watch("inline", "192.168.100.1") is None

    def test_a_missing_lease_file_is_not_a_crash(self, tmp_path):
        hm.LEASES = tmp_path / "does-not-exist"
        assert hm.neighbour_to_watch("inline", "192.168.100.1") is None

    def test_garbage_lines_are_skipped(self, tmp_path):
        self._leases(tmp_path,
                     "not a lease\n"
                     "duid 00:01:02\n"
                     "1789000000 aa:bb:cc:dd:ee:02 192.168.100.45 router *\n")
        assert hm.neighbour_to_watch("inline", "192.168.100.1") == "192.168.100.45"


class TestReachesInternet:
    def test_it_does_not_use_ping(self, monkeypatch):
        # The whole point: on this box the tunnel's tun answers ICMP for every
        # address, including ones nobody on earth replies to, so a ping-based
        # check cannot fail and never could.
        called = []
        monkeypatch.setattr(hm, "ping", lambda h: called.append(h) or True)
        monkeypatch.setattr(hm.socket, "socket", _FakeSocket.factory(ok=False))
        assert hm.reaches_internet() is False
        assert called == []

    def test_one_reachable_operator_is_enough(self, monkeypatch):
        monkeypatch.setattr(hm.socket, "socket", _FakeSocket.factory(ok_on=1))
        assert hm.reaches_internet() is True

    def test_both_unreachable_is_a_dead_wan(self, monkeypatch):
        monkeypatch.setattr(hm.socket, "socket", _FakeSocket.factory(ok=False))
        assert hm.reaches_internet() is False

    def test_the_probe_is_marked_to_bypass_interception(self, monkeypatch):
        # Without the mark the probe is intercepted and answered by the very
        # machinery it is supposed to be checking.
        seen = []
        monkeypatch.setattr(hm.socket, "socket",
                            _FakeSocket.factory(ok=True, record=seen))
        hm.reaches_internet()
        assert (socket.SOL_SOCKET, hm.SO_MARK, hm.BYPASS_MARK) in seen


class _FakeSocket:
    """Stands in for a TCP socket without touching the network."""

    def __init__(self, ok, ok_on, record, counter):
        self._ok, self._ok_on, self._record, self._counter = ok, ok_on, record, counter

    @classmethod
    def factory(cls, ok=True, ok_on=None, record=None):
        counter = {"n": 0}
        return lambda *a, **k: cls(ok, ok_on, record, counter)

    def setsockopt(self, *args):
        if self._record is not None:
            self._record.append(args)

    def settimeout(self, t):
        pass

    def connect(self, addr):
        self._counter["n"] += 1
        if self._ok_on is not None:
            if self._counter["n"] != self._ok_on:
                raise OSError("refused")
            return
        if not self._ok:
            raise OSError("refused")

    def close(self):
        pass


class TestLeaseDuration:
    def test_the_forms_systemd_actually_writes(self):
        assert hm.parse_duration("10min") == 600
        assert hm.parse_duration("8min 45s") == 525
        assert hm.parse_duration("1h 30min") == 5400
        assert hm.parse_duration("1h") == 3600

    def test_a_bare_number_is_seconds(self):
        assert hm.parse_duration("600") == 600

    def test_nothing_parseable_is_none_not_zero(self):
        # None means "could not read"; zero would mean "expires immediately",
        # and the caller treats those very differently.
        assert hm.parse_duration("") is None
        assert hm.parse_duration("forever") is None


class TestWanAddressChange:
    def _monitor(self, tmp_path, monkeypatch, addr):
        monkeypatch.setattr(hm, "WAN_CHANGES", tmp_path / "wan-changes.json")
        monkeypatch.setattr(hm, "iface_cidr", lambda i: addr)
        monkeypatch.setattr(hm, "lease_lifetime", lambda i: None)
        logged = []
        monkeypatch.setattr(hm, "log", lambda m: logged.append(m))
        return logged

    def test_the_first_sighting_is_not_a_change(self, tmp_path, monkeypatch):
        logged = self._monitor(tmp_path, monkeypatch, "100.113.192.178/19")
        st = hm.note_wan_address({}, "enp1s0")
        assert st["wan_cidr"] == "100.113.192.178/19"
        assert not [m for m in logged if "changed" in m]

    def test_a_new_address_is_announced(self, tmp_path, monkeypatch):
        logged = self._monitor(tmp_path, monkeypatch, "100.101.243.40/20")
        hm.note_wan_address({"wan_cidr": "100.116.44.163/16"}, "enp1s0")
        said = [m for m in logged if "changed" in m]
        assert said and "100.116.44.163/16" in said[0] and "100.101.243.40/20" in said[0]

    def test_a_changed_prefix_is_called_out_separately(self, tmp_path, monkeypatch):
        # /16 to /19 is a different piece of the provider's network, not just a
        # renumbering, and it is what happened here.
        logged = self._monitor(tmp_path, monkeypatch, "100.113.192.178/19")
        hm.note_wan_address({"wan_cidr": "100.116.44.163/16"}, "enp1s0")
        assert any("/16 → /19" in m for m in logged)

    def test_the_change_is_written_down_for_later(self, tmp_path, monkeypatch):
        import json
        self._monitor(tmp_path, monkeypatch, "100.101.243.40/20")
        hm.note_wan_address({"wan_cidr": "100.116.44.163/16"}, "enp1s0")
        hist = json.loads((tmp_path / "wan-changes.json").read_text())
        assert hist[-1]["from"] == "100.116.44.163/16"
        assert hist[-1]["to"] == "100.101.243.40/20"

    def test_history_stays_bounded(self, tmp_path, monkeypatch):
        import json
        monkeypatch.setattr(hm, "WAN_CHANGES", tmp_path / "wan-changes.json")
        monkeypatch.setattr(hm, "lease_lifetime", lambda i: None)
        monkeypatch.setattr(hm, "log", lambda m: None)
        st = {"wan_cidr": "10.0.0.0/8"}
        for i in range(hm.WAN_CHANGES_MAX + 10):
            monkeypatch.setattr(hm, "iface_cidr", lambda x, i=i: "10.0.0.%d/8" % (i + 1))
            st = hm.note_wan_address(st, "enp1s0")
        assert len(json.loads((tmp_path / "wan-changes.json").read_text())) == hm.WAN_CHANGES_MAX

    def test_a_short_lease_is_pointed_out_once(self, tmp_path, monkeypatch):
        logged = self._monitor(tmp_path, monkeypatch, "100.113.192.178/19")
        monkeypatch.setattr(hm, "lease_lifetime", lambda i: 600)
        st = hm.note_wan_address({}, "enp1s0")
        assert len([m for m in logged if "lease lasts" in m]) == 1
        hm.note_wan_address(st, "enp1s0")
        assert len([m for m in logged if "lease lasts" in m]) == 1

    def test_an_unreadable_address_changes_nothing(self, tmp_path, monkeypatch):
        self._monitor(tmp_path, monkeypatch, None)
        st = hm.note_wan_address({"wan_cidr": "100.116.44.163/16"}, "enp1s0")
        assert st["wan_cidr"] == "100.116.44.163/16"


class TestWhoIssuedTheAddress:
    def _setup(self, tmp_path, monkeypatch, addr, issuer):
        monkeypatch.setattr(hm, "WAN_CHANGES", tmp_path / "wan-changes.json")
        monkeypatch.setattr(hm, "WAN_CURRENT", tmp_path / "wan-current.json")
        monkeypatch.setattr(hm, "iface_cidr", lambda i: addr)
        monkeypatch.setattr(hm, "lease_lifetime", lambda i: None)
        monkeypatch.setattr(hm, "lease_issuer", lambda i: issuer)
        logged = []
        monkeypatch.setattr(hm, "log", lambda m: logged.append(m))
        return logged

    def test_a_different_server_is_called_out(self, tmp_path, monkeypatch):
        # What happened on 2026-09-10: the new address came from 100.105.144.1
        # instead of 100.116.0.1 -- the provider rebuilding the session after a
        # payment, not a lease renewal. Working that out took a conversation.
        import json
        logged = self._setup(tmp_path, monkeypatch, "100.101.243.40/20",
                             {"server": "100.105.144.1", "gateway": "100.101.240.1"})
        hm.note_wan_address({"wan_cidr": "100.116.44.163/16",
                             "wan_issuer": {"server": "100.116.0.1"}}, "enp1s0")
        hist = json.loads((tmp_path / "wan-changes.json").read_text())
        assert hist[-1]["different_server"] is True
        assert hist[-1]["server_from"] == "100.116.0.1"
        assert hist[-1]["server_to"] == "100.105.144.1"
        assert any("different DHCP server" in m for m in logged)

    def test_the_same_server_is_not_called_out(self, tmp_path, monkeypatch):
        import json
        logged = self._setup(tmp_path, monkeypatch, "100.116.44.200/16",
                             {"server": "100.116.0.1"})
        hm.note_wan_address({"wan_cidr": "100.116.44.163/16",
                             "wan_issuer": {"server": "100.116.0.1"}}, "enp1s0")
        hist = json.loads((tmp_path / "wan-changes.json").read_text())
        assert hist[-1]["different_server"] is False
        assert not any("different DHCP server" in m for m in logged)

    def test_an_unknown_previous_server_claims_nothing(self, tmp_path, monkeypatch):
        # First change after an upgrade: we never recorded the old issuer, so
        # "a different server" is not something we are entitled to say.
        import json
        self._setup(tmp_path, monkeypatch, "10.0.0.2/24", {"server": "10.0.0.1"})
        hm.note_wan_address({"wan_cidr": "10.0.0.1/24"}, "enp1s0")
        hist = json.loads((tmp_path / "wan-changes.json").read_text())
        assert hist[-1]["different_server"] is False

    def test_the_issuer_is_remembered_for_next_time(self, tmp_path, monkeypatch):
        self._setup(tmp_path, monkeypatch, "10.0.0.2/24", {"server": "10.0.0.1"})
        st = hm.note_wan_address({}, "enp1s0")
        assert st["wan_issuer"]["server"] == "10.0.0.1"


# ── the own cascade's egresses (2026-10-22) ──────────────────────────────────
CT = (
    # the night's flow: answered to the private source -- never NATed
    "udp      17 119 src=192.168.244.6 dst=31.58.46.52 sport=48519 dport=45587 "
    "src=31.58.46.52 dst=192.168.244.6 sport=45587 dport=48519 [ASSURED] mark=0 use=1\n"
    # a healthy one: answered to the WAN address
    "udp      17 119 src=192.168.244.6 dst=31.58.46.52 sport=40001 dport=45587 "
    "src=31.58.46.52 dst=100.116.102.41 sport=45587 dport=40001 [ASSURED] mark=0 use=1\n"
    # bridge to bridge: private on purpose
    "tcp      6 431999 ESTABLISHED src=192.168.244.6 dst=192.168.244.10 sport=5000 dport=1086 "
    "src=192.168.244.10 dst=192.168.244.6 sport=1086 dport=5000 [ASSURED] mark=0 use=1\n"
    "conntrack v1.4.8 (conntrack-tools): 3 flow entries have been shown.\n"
)


class TestUnnattedFlows:
    def test_finds_only_the_flow_answered_to_the_private_source(self):
        got = hm.unnatted_flows(CT, "192.168.244.6")
        assert got == [{"proto": "udp", "src": "192.168.244.6", "dst": "31.58.46.52",
                        "sport": "48519", "dport": "45587"}]

    def test_other_sources_are_not_its_business(self):
        assert hm.unnatted_flows(CT, "192.168.244.10") == []

    def test_fix_deletes_exactly_that_flow(self, monkeypatch):
        calls = []

        def run(*cmd, timeout=20):
            calls.append(cmd)
            class R: returncode = 0; stdout = CT if cmd[:2] == ("conntrack", "-L") and "192.168.244.6" in cmd else ""; stderr = ""
            return R()
        monkeypatch.setattr(hm, "run", run)
        monkeypatch.setattr(hm, "log", lambda m: None)
        hm.fix_unnatted_flows()
        deletes = [c for c in calls if c[:2] == ("conntrack", "-D")]
        assert deletes == [("conntrack", "-D", "-p", "udp", "-s", "192.168.244.6", "-d", "31.58.46.52",
                            "--sport", "48519", "--dport", "45587")]


class TestCheckAwg:
    NOW = 1_800_000_000.0

    def _env(self, monkeypatch, handshake, up_for=3600, internet=True, active=True):
        calls = []

        def run(*cmd, timeout=20):
            calls.append(cmd)
            out = ""
            if "latest-handshakes" in cmd:
                out = "peerkey=\t%d\n" % handshake
            class R: returncode = 0; stdout = out; stderr = ""
            return R()
        monkeypatch.setattr(hm, "run", run)
        monkeypatch.setattr(hm, "log", lambda m: None)
        monkeypatch.setattr(hm, "svc_active", lambda s: active)
        monkeypatch.setattr(hm, "unit_up_for", lambda u: up_for)
        monkeypatch.setattr(hm, "reaches_internet", lambda: internet)
        return calls

    @staticmethod
    def _acts(calls):
        return [c for c in calls if c[0] in ("conntrack", "systemctl")]

    def test_fresh_handshake_is_left_alone(self, monkeypatch):
        calls = self._env(monkeypatch, handshake=int(self.NOW) - 40)
        assert hm.check_awg({"awg_stale": 1}, self.NOW) == {} and self._acts(calls) == []

    def test_silent_first_drops_flows_then_restarts(self, monkeypatch):
        calls = self._env(monkeypatch, handshake=int(self.NOW) - 900)
        st = hm.check_awg({}, self.NOW)
        assert self._acts(calls) == [("conntrack", "-D", "-s", "192.168.244.6")]
        calls.clear()
        st = hm.check_awg(st, self.NOW + 60)               # too soon for more
        assert self._acts(calls) == []
        st = hm.check_awg(st, self.NOW + hm.AWG_STALE_SEC)
        assert self._acts(calls) == [("systemctl", "restart", "shunt-driver@amnezia")]
        calls.clear()
        hm.check_awg(st, self.NOW + 2 * hm.AWG_STALE_SEC)   # restarts are rationed
        assert self._acts(calls) == []

    def test_never_handshaken_counts_once_the_unit_had_time(self, monkeypatch):
        calls = self._env(monkeypatch, handshake=0, up_for=60)
        hm.check_awg({}, self.NOW)
        assert self._acts(calls) == []
        calls = self._env(monkeypatch, handshake=0, up_for=600)
        hm.check_awg({}, self.NOW)
        assert self._acts(calls) == [("conntrack", "-D", "-s", "192.168.244.6")]

    def test_a_dead_wan_is_not_the_tunnels_fault(self, monkeypatch):
        calls = self._env(monkeypatch, handshake=int(self.NOW) - 900, internet=False)
        hm.check_awg({}, self.NOW)
        assert self._acts(calls) == []

    def test_stopped_egress_is_not_watched(self, monkeypatch):
        calls = self._env(monkeypatch, handshake=0, active=False)
        assert hm.check_awg({"awg_stale": 5}, self.NOW) == {} and self._acts(calls) == []



class TestEnvironmentMemory:
    """A change made across a blank reading is still A -> B (2026-10)."""

    def test_known_values_survive_a_blank_cycle(self, monkeypatch, tmp_path):
        raised = []
        monkeypatch.setattr(hm, "DIAGNOSIS", tmp_path / "d.json")
        monkeypatch.setattr(hm, "raise_attention", lambda k, t, d="": raised.append(t))
        monkeypatch.setattr(hm, "clear_attention", lambda k: None)
        monkeypatch.setattr(hm, "log", lambda m: None)
        env = {"class": "CGNAT", "prefix": "16", "gateway": "100.116.0.1",
               "lease_band": "короткая", "dhcp_server": "100.116.0.1"}
        readings = iter([env, dict.fromkeys(env), dict(env, dhcp_server="100.200.0.1")])
        monkeypatch.setattr(hm.dg, "ladder", lambda wan, socks=None: {"environment": next(readings), "healthy": True})
        st = hm.run_diagnosis({}, "enp1s0")
        st = hm.run_diagnosis(st, "enp1s0")          # blank: nothing said, nothing forgotten
        assert raised == [] and st["environment"]["dhcp_server"] == "100.116.0.1"
        hm.run_diagnosis(st, "enp1s0")
        assert raised == ["DHCP-сервер изменился: 100.116.0.1 → 100.200.0.1. Причина смены сервера не установлена."]


RULES_AFTER_EARLY_START = """\
0:	from all lookup local
40:	from all fwmark 0xff lookup main
50:	from all to 1.1.1.1 lookup main
50:	from all to 1.0.0.1 lookup main
50:	from all uidrange 994-994 lookup main
100:	from all fwmark 0x1 lookup 100
32766:	from all lookup main
"""

LEASE = """\
# This is private data. Do not parse.
ADDRESS=100.111.202.136
ROUTER=100.111.192.1
SERVER_ADDRESS=100.111.192.1
DNS=213.234.193.1 85.21.2.1
LIFETIME=10min
"""


class TestResolverRulesFollowTheLease:
    """The 27 Nov outage: shunt.service started before the WAN lease arrived,
    iptables.sh found no DNS= in it and added no priority-50 rules, so every
    .ru query went into the tunnel, where the ISP resolvers do not answer."""

    def _env(self, monkeypatch, tmp_path, rules, lease=LEASE):
        leases = tmp_path / "leases"
        leases.mkdir()
        if lease is not None:
            (leases / "2").write_text(lease)
        monkeypatch.setattr(hm, "NETIF_LEASES", leases)
        calls = []

        def run(*cmd, timeout=20):
            calls.append(cmd)
            class R: returncode = 0; stdout = rules if cmd == ("ip", "rule", "show") else ""; stderr = ""
            return R()
        monkeypatch.setattr(hm, "run", run)
        logged = []
        monkeypatch.setattr(hm, "log", logged.append)
        return calls, logged

    def test_resolvers_for_direct_names_are_kept_and_added(self, monkeypatch, tmp_path):
        """2026-12-08: Yandex DNS added to dns.upstream_ru as a fallback had its
        rule deleted every cycle because the lease did not name it."""
        rules = ("0:\tfrom all lookup local\n"
                 "50:\tfrom all to 213.234.193.1 lookup main\n"
                 "50:\tfrom all to 85.21.2.1 lookup main\n"
                 "50:\tfrom all to 77.88.8.8 lookup main\n")
        calls, logged = self._env(monkeypatch, tmp_path, rules)
        (tmp_path / "settings.json").write_text(
            '{"dns": {"upstream_ru": ["213.234.193.1", "85.21.2.1", "77.88.8.8", "77.88.8.1#5353", "x"]}}')
        monkeypatch.setattr(hm, "SETTINGS", tmp_path / "settings.json")
        hm.sync_resolver_rules()
        changes = [c for c in calls if c[:2] == ("ip", "rule") and c[2] in ("add", "del")]
        assert changes == [("ip", "rule", "add", "to", "77.88.8.1/32", "priority", "50", "lookup", "main")]

    def test_reads_the_resolvers_the_lease_names(self, monkeypatch, tmp_path):
        self._env(monkeypatch, tmp_path, "")
        assert hm.lease_resolvers() == ["213.234.193.1", "85.21.2.1"]

    def test_ipv6_and_junk_are_not_resolvers(self, monkeypatch, tmp_path):
        self._env(monkeypatch, tmp_path, "", lease="DNS=2a00:1::1 10.0.0.53 x.y\n")
        assert hm.lease_resolvers() == ["10.0.0.53"]

    def test_adds_the_rules_a_late_lease_brought(self, monkeypatch, tmp_path):
        calls, logged = self._env(monkeypatch, tmp_path, RULES_AFTER_EARLY_START)
        hm.sync_resolver_rules()
        adds = [c for c in calls if c[:3] == ("ip", "rule", "add")]
        assert adds == [
            ("ip", "rule", "add", "to", "213.234.193.1/32", "priority", "50", "lookup", "main"),
            ("ip", "rule", "add", "to", "85.21.2.1/32", "priority", "50", "lookup", "main"),
        ]
        assert any("AUTO-FIX" in m and "213.234.193.1" in m for m in logged)

    def test_nothing_to_do_when_rules_match(self, monkeypatch, tmp_path):
        rules = RULES_AFTER_EARLY_START + (
            "50:\tfrom all to 213.234.193.1 lookup main\n"
            "50:\tfrom all to 85.21.2.1 lookup main\n")
        calls, logged = self._env(monkeypatch, tmp_path, rules)
        hm.sync_resolver_rules()
        assert [c for c in calls if c[:3] in (("ip", "rule", "add"), ("ip", "rule", "del"))] == []
        assert logged == []

    def test_resolvers_the_provider_dropped_are_removed(self, monkeypatch, tmp_path):
        rules = RULES_AFTER_EARLY_START + (
            "50:\tfrom all to 213.234.193.1 lookup main\n"
            "50:\tfrom all to 85.21.2.1 lookup main\n"
            "50:\tfrom all to 10.9.9.9 lookup main\n")
        calls, _ = self._env(monkeypatch, tmp_path, rules)
        hm.sync_resolver_rules()
        dels = [c for c in calls if c[:3] == ("ip", "rule", "del")]
        assert dels == [("ip", "rule", "del", "to", "10.9.9.9/32", "priority", "50", "lookup", "main")]

    def test_fixed_rules_are_never_touched(self, monkeypatch, tmp_path):
        calls, _ = self._env(monkeypatch, tmp_path, RULES_AFTER_EARLY_START)
        hm.sync_resolver_rules()
        dels = [c for c in calls if c[:3] == ("ip", "rule", "del")]
        assert dels == []   # 1.1.1.1, 1.0.0.1 and the uidrange rules stay

    def test_no_lease_means_hands_off(self, monkeypatch, tmp_path):
        # Without a lease we cannot tell a stale resolver from a current one,
        # so nothing is added and nothing is removed.
        rules = RULES_AFTER_EARLY_START + "50:\tfrom all to 213.234.193.1 lookup main\n"
        calls, logged = self._env(monkeypatch, tmp_path, rules, lease=None)
        hm.sync_resolver_rules()
        assert [c for c in calls if c[:2] == ("ip", "rule") and c[2] in ("add", "del")] == []
        assert logged == []

    def test_a_lease_naming_a_fixed_destination_converges(self, monkeypatch, tmp_path):
        # A provider that hands out 1.1.1.1 must not get a fresh "missing rule"
        # every cycle: that rule already exists, iptables.sh put it there.
        calls, logged = self._env(monkeypatch, tmp_path, RULES_AFTER_EARLY_START,
                                  lease="DNS=1.1.1.1 1.0.0.1\n")
        hm.sync_resolver_rules()
        assert [c for c in calls if c[:2] == ("ip", "rule") and c[2] in ("add", "del")] == []
        assert logged == []


def _ladder(egress_ok, label_free_detail="туннель не отвечает"):
    """A ladder as diagnose.ladder writes it, everything up to the egress met."""
    rungs = [{"key": k, "title": t, "ok": True, "detail": "", "owner": o, "fixable_here": f}
             for k, t, o, f in hm.dg.RUNGS[:-1]]
    k, t, o, f = hm.dg.RUNGS[-1]
    rungs.append({"key": k, "title": t, "ok": egress_ok,
                  "detail": "туннель отвечает" if egress_ok else label_free_detail,
                  "owner": o, "fixable_here": f})
    return {"ts": 1, "healthy": egress_ok, "environment": {}, "rungs": rungs,
            "first_unmet": None if egress_ok else "egress",
            "owner": None if egress_ok else o, "fixable_here": False if egress_ok else f,
            "summary": "всё в порядке" if egress_ok else "%s — %s" % (t, label_free_detail)}


class TestTheEgressThatCarriesTheHouse:
    """
    2026-12-07: the Riga -> US hop of the own cascade stalled for three minutes
    and the house lost everything tunnelled. The ladder said "всё в порядке"
    throughout: its egress rung probed AdGuard on 127.0.0.1:1081, a reserve
    nobody was using, while AmneziaWG carried the house.
    """

    def _settings(self, tmp_path, monkeypatch, active="amnezia"):
        f = tmp_path / "settings.json"
        f.write_text('{"egress_order": ["amnezia", "trusttunnel", "adguard"], '
                     '"egress_active": "%s", "egresses": {"amnezia": {"enabled": true}, '
                     '"trusttunnel": {"enabled": true}}}' % active)
        monkeypatch.setattr(hm, "SETTINGS", f)
        import egresses
        monkeypatch.setattr(egresses, "configured", lambda ident, base=None: True)

    def test_the_house_egress_is_the_active_one(self, tmp_path, monkeypatch):
        self._settings(tmp_path, monkeypatch)
        assert hm.house_egress()[0] == "amnezia"
        assert hm.house_egress()[2] == "192.168.244.6:1083"

    def test_no_settings_means_adguard_as_before(self, tmp_path, monkeypatch):
        monkeypatch.setattr(hm, "SETTINGS", tmp_path / "missing.json")
        assert hm.house_egress() == ("adguard", "AdGuard VPN", "127.0.0.1:1081")

    def test_the_ladder_probes_the_house_egress(self, tmp_path, monkeypatch):
        self._settings(tmp_path, monkeypatch)
        seen = []
        monkeypatch.setattr(hm, "DIAGNOSIS", tmp_path / "d.json")
        monkeypatch.setattr(hm, "raise_attention", lambda *a, **k: None)
        monkeypatch.setattr(hm, "clear_attention", lambda k: None)
        monkeypatch.setattr(hm, "log", lambda m: None)
        monkeypatch.setattr(hm.dg, "ladder",
                            lambda wan, socks="127.0.0.1:1081": seen.append(socks) or _ladder(True))
        hm.run_diagnosis({}, "enp1s0")
        assert seen == ["192.168.244.6:1083"]

    def test_a_healthy_egress_is_named(self):
        d = hm.name_egress(_ladder(True), "amnezia", "AmneziaWG (свой каскад)", None)
        assert d["healthy"]
        assert d["rungs"][-1]["detail"] == "AmneziaWG (свой каскад): туннель отвечает"

    def test_dead_cascade_with_live_link_to_riga_is_beyond_the_gateway(self):
        d = hm.name_egress(_ladder(False), "amnezia", "AmneziaWG (свой каскад)", 40)
        assert not d["healthy"]
        assert d["owner"] == "сервер каскада"
        assert d["fixable_here"] is False
        assert d["rungs"][-1]["owner"] == "сервер каскада"
        assert "Рига" in d["summary"] and "40 с" in d["summary"]

    def test_warp_rides_amnezia_and_is_judged_the_same_way(self):
        d = hm.name_egress(_ladder(False), "warp", "Cloudflare WARP (через каскад)", 40)
        assert d["owner"] == "сервер каскада"

    def test_dead_cascade_with_silent_awg_stays_ours(self):
        # A stale handshake is the gateway's to act on (check_awg); saying
        # "the server" then would send a person to the wrong box.
        d = hm.name_egress(_ladder(False), "amnezia", "AmneziaWG (свой каскад)", 600)
        assert d["owner"] == "на шлюзе" and d["fixable_here"] is True
        assert "AmneziaWG (свой каскад) не отвечает" in d["summary"]

    def test_dead_adguard_is_not_blamed_on_the_cascade(self):
        d = hm.name_egress(_ladder(False), "adguard", "AdGuard VPN", 40)
        assert d["owner"] == "на шлюзе"
        assert "AdGuard VPN не отвечает" in d["summary"]

    def test_a_failure_above_the_egress_is_left_alone(self):
        d = _ladder(False)
        d["rungs"][3].update(ok=False)
        d["rungs"][-1].update(ok=None, detail="не проверялось — выше по цепочке уже обрыв")
        d.update(first_unmet="internet", owner="снаружи", summary="Путь в интернет — нет")
        before = json.dumps(d, sort_keys=True)
        assert json.dumps(hm.name_egress(d, "amnezia", "AmneziaWG", 40), sort_keys=True) == before


class TestOutageIsWrittenDown:
    """health.log said nothing at all for the whole 2026-12-07 outage."""

    def _run(self, monkeypatch, tmp_path, verdicts):
        logged, raised, cleared = [], [], []
        monkeypatch.setattr(hm, "DIAGNOSIS", tmp_path / "d.json")
        monkeypatch.setattr(hm, "SETTINGS", tmp_path / "missing.json")
        monkeypatch.setattr(hm, "raise_attention", lambda k, t, d="": raised.append((k, t)))
        monkeypatch.setattr(hm, "clear_attention", lambda k: cleared.append(k))
        monkeypatch.setattr(hm, "log", logged.append)
        monkeypatch.setattr(hm, "awg_handshake_age", lambda now=None: None)
        it = iter(verdicts)
        monkeypatch.setattr(hm.dg, "ladder", lambda wan, socks=None: _ladder(next(it)))
        clock = iter(range(1000, 10000, 60))
        monkeypatch.setattr(hm.time, "time", lambda: next(clock))
        st = {}
        for _ in verdicts:
            st = hm.run_diagnosis(st, "enp1s0")
        return logged, raised, cleared

    def test_start_and_end_are_logged_once_each(self, monkeypatch, tmp_path):
        logged, raised, _ = self._run(monkeypatch, tmp_path, [True, False, False, False, True])
        path = [m for m in logged if m.startswith("PATH")]
        assert len(path) == 2
        assert "AdGuard VPN не отвечает" in path[0]
        assert "восстановлен" in path[1] and "180 с" in path[1]
        assert [k for k, _ in raised] == ["path"] * 3

    def test_a_healthy_house_logs_nothing(self, monkeypatch, tmp_path):
        logged, raised, cleared = self._run(monkeypatch, tmp_path, [True, True])
        assert not [m for m in logged if m.startswith("PATH")]
        assert raised == [] and cleared == ["path", "path"]
