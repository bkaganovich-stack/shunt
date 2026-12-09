"""
Step 5 of the egress-drivers plan: the catalog is read from the installed
drivers, a new driver joins the order switched off, and its forms are drawn
from its inputs.
"""
import copy
import json
import os
import shutil
import stat
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src" / "web"))
import egresses as eg  # noqa: E402

er = eg._runner()

DEMO = {
    "id": "demo", "label": "Демо-выход", "kind": "socks", "contract": 1,
    "client": {"exec": ["{driver}/client", "{cred}"], "ready": {"listen": "127.0.0.1:1085", "timeout": 30}},
    "endpoints": "any",
    "inputs": [
        {"key": "token", "type": "password", "secret": True, "required": True, "label": "Токен"},
        {"key": "profile", "type": "file", "label": "Профиль"},
        {"key": "region", "type": "choice", "choices": ["eu", "us"], "default": "eu", "label": "Регион"},
        {"key": "mtu", "type": "int", "min": 1280, "max": 1500, "label": "MTU"},
        {"key": "fast", "type": "bool", "label": "Быстро"},
        {"key": "legacy", "type": "text", "file": "legacy", "label": "Старое поле"},
    ],
}


@pytest.fixture
def world(monkeypatch, tmp_path):
    drivers = tmp_path / "drivers"
    shutil.copytree(ROOT / "drivers", drivers)
    (drivers / "demo").mkdir()
    (drivers / "demo" / "driver.json").write_text(json.dumps(DEMO, ensure_ascii=False))
    cfg = tmp_path / "config"
    cfg.mkdir()
    monkeypatch.setattr(er, "DRIVERS", drivers)
    monkeypatch.setattr(er, "CFG", cfg)
    monkeypatch.setattr(eg, "EGRESS_DIR", cfg / "egress")
    eg._CACHE.clear()
    yield SimpleNamespace(drivers=drivers, cfg=cfg, egress=cfg / "egress")
    eg._CACHE.clear()


class TestCatalog:
    def test_the_shipped_drivers_make_the_same_catalog_as_before(self):
        c = eg.CATALOG
        assert set(c) == {"adguard", "amnezia", "trusttunnel", "fptn", "warp", "openvpn"}
        assert (c["amnezia"]["host"], c["amnezia"]["port"], c["amnezia"]["unit"]) == \
            ("192.168.244.6", 1083, "shunt-driver@amnezia.service")
        assert (c["trusttunnel"]["host"], c["trusttunnel"]["port"]) == ("192.168.244.10", 1084)
        assert (c["fptn"]["host"], c["fptn"]["port"]) == ("192.168.244.2", 1082)
        assert c["warp"] == {"label": "Cloudflare WARP (через каскад)", "host": "192.168.244.6",
                             "port": 1086, "via": "amnezia", "tcp_only": True, "iface": "vd1",
                             "driver": True}
        assert eg.unit("warp") == "shunt-driver@amnezia.service"

    def test_internal_drivers_are_not_egresses(self):
        assert "selftest" not in eg.CATALOG and "warptt" not in eg.CATALOG

    def test_a_new_driver_appears_switched_off_and_without_an_address(self, world):
        c = eg.CATALOG["demo"]
        assert c["label"] == "Демо-выход" and c["unit"] == "shunt-driver@demo.service"
        assert c["host"] is None and c["port"] is None
        assert eg.socks({}, "demo") == ("127.0.0.1", 0)
        assert not eg.enabled({}, "demo", is_configured=lambda e: True)

    def test_it_joins_the_order_after_the_usual_ones_and_before_keys(self, world):
        s = {"vpn_servers": [{"id": "k1", "key": "ss://x", "socks_port": 11001}],
             "egress_order": ["fptn", "adguard"]}
        assert eg.order(s) == ["fptn", "adguard", "amnezia", "trusttunnel", "warp", "demo", "openvpn",
                               "key-k1"]
        assert eg.order({}) == ["adguard", "amnezia", "trusttunnel", "fptn", "warp", "demo", "openvpn"]

    def test_a_saved_place_is_kept(self, world):
        assert eg.order({"egress_order": ["demo", "adguard"]})[:2] == ["demo", "adguard"]

    def test_enabling_gives_it_the_first_free_slot(self, world):
        eg.ensure_slot("demo")
        c = eg.CATALOG["demo"]
        assert (c["host"], c["port"], c["iface"]) == ("192.168.244.14", 1093, "vd3")
        assert json.loads((world.cfg / "egress-slots.json").read_text()) == {"demo": 3}
        eg.ensure_slot("demo")                      # the second time changes nothing
        assert eg.socks({}, "demo") == ("192.168.244.14", 1093)

    def test_an_uninstalled_driver_leaves_the_catalog(self, world):
        shutil.rmtree(world.drivers / "demo")
        assert "demo" not in eg.CATALOG
        assert "demo" not in eg.order({"egress_order": ["demo", "adguard"]})

    def test_a_replaced_manifest_is_read_again(self, world):
        assert eg.CATALOG["demo"]["label"] == "Демо-выход"
        f = world.drivers / "demo" / "driver.json"
        f.write_text(json.dumps(dict(DEMO, label="Новое имя"), ensure_ascii=False))
        os.utime(f, ns=(f.stat().st_atime_ns, f.stat().st_mtime_ns + 1_000_000_000))
        assert eg.CATALOG["demo"]["label"] == "Новое имя"

    def test_a_driver_whose_manifest_comes_after_its_directory_appears(self, world):
        (world.drivers / "late").mkdir()
        assert "late" not in eg.CATALOG
        (world.drivers / "late" / "driver.json").write_text(
            json.dumps(dict(DEMO, id="late", label="Поздний"), ensure_ascii=False))
        assert eg.CATALOG["late"]["label"] == "Поздний"

    def test_a_broken_manifest_is_skipped_not_fatal(self, world):
        (world.drivers / "broken").mkdir()
        (world.drivers / "broken" / "driver.json").write_text("{")
        assert "broken" not in eg.CATALOG and "demo" in eg.CATALOG


class TestConfigured:
    def test_needs_every_required_stored_input(self, world):
        assert not eg.configured("demo", base=world.egress)
        (world.egress / "demo").mkdir(parents=True)
        (world.egress / "demo" / "token").write_text("t\n")
        assert eg.configured("demo", base=world.egress)          # profile is optional

    def test_the_cascade_needs_its_config_file(self, world):
        (world.egress / "amnezia").mkdir(parents=True)
        (world.egress / "amnezia" / "junk").write_text("x")
        assert not eg.configured("amnezia", base=world.egress)
        assert not eg.configured("warp", base=world.egress)
        (world.egress / "amnezia" / "awg.conf").write_text("x")
        assert eg.configured("amnezia", base=world.egress) and eg.configured("warp", base=world.egress)

    def test_fptn_needs_its_token(self, world):
        assert not eg.configured("fptn", base=world.egress)
        (world.egress / "fptn").mkdir(parents=True)
        (world.egress / "fptn" / "token").write_text("fptn:x\n")
        assert eg.configured("fptn", base=world.egress)

    def test_adguard_and_keys_carry_their_own(self, world):
        assert eg.configured("adguard", base=world.egress) and eg.configured("key-x", base=world.egress)


class TestParams:
    def test_plain_inputs_without_a_file_of_their_own(self, world):
        keys = [i["key"] for i in eg.plain_inputs(eg.drivers()["demo"])]
        assert keys == ["region", "mtu", "fast"]
        assert [i["key"] for i in eg.plain_inputs(eg.drivers()["fptn"])] == ["bypass"]

    def test_values_are_checked_against_the_manifest(self, world):
        assert eg.clean_params("demo", {"region": "us", "mtu": "1400", "fast": True}) == \
            {"region": "us", "mtu": 1400, "fast": True}
        assert eg.clean_params("demo", {"region": None, "mtu": ""}) == {"region": None, "mtu": None}

    @pytest.mark.parametrize("data", [
        {"region": "asia"}, {"mtu": 9000}, {"mtu": "x"}, {"fast": "yes"},
        {"token": "secret"}, {"profile": "x"}, {"legacy": "x"}, {"nope": 1}, [],
    ])
    def test_anything_else_is_refused(self, world, data):
        with pytest.raises(ValueError):
            eg.clean_params("demo", data)

    def test_fptn_bypass_is_a_parameter_its_server_is_not(self):
        assert eg.clean_params("fptn", {"bypass": "sni-spoofing-chrome-149"}) == \
            {"bypass": "sni-spoofing-chrome-149"}
        with pytest.raises(ValueError):
            eg.clean_params("fptn", {"server": "USA-2"})

    def test_the_cascade_keeps_its_own_checks(self):
        with pytest.raises(ValueError):
            eg.clean_params("amnezia", {"mtu": 9000})
        with pytest.raises(ValueError):
            eg.clean_params("warp", {"x": 1})


# ── The API ─────────────────────────────────────────────────────────────────
import main as m  # noqa: E402


@pytest.fixture
def api(world, monkeypatch):
    state = copy.deepcopy(m.DEFAULT_SETTINGS)
    state.update(adguard={"enabled": True, "socks_host": "127.0.0.1", "socks_port": 1081},
                 fptn={"enabled": False})
    runs = []
    monkeypatch.setattr(m, "load_settings", lambda: copy.deepcopy(state))
    monkeypatch.setattr(m, "save_settings", lambda s: (state.clear(), state.update(s)))
    monkeypatch.setattr(m.subprocess, "run",
                        lambda a, **k: runs.append(a) or SimpleNamespace(stdout="active", returncode=0))
    monkeypatch.setattr(m, "apply_config", lambda s, why, **k: (True, None))

    async def quick(host, port, timeout=3):
        return host == "127.0.0.1" and port == 1081
    monkeypatch.setattr(m, "_quick_alive", quick)
    m.app.dependency_overrides[m.auth_dep] = lambda: "test"
    from fastapi.testclient import TestClient
    yield TestClient(m.app), state, runs, world
    m.app.dependency_overrides.clear()


def test_the_listing_describes_a_drivers_inputs_and_never_their_values(api):
    client, state, runs, w = api
    (w.egress / "demo").mkdir(parents=True)
    (w.egress / "demo" / "token").write_text("very-secret\n")
    rows = {r["id"]: r for r in client.get("/api/egresses").json()["egresses"]}
    d = rows["demo"]
    assert d["label"] == "Демо-выход" and not d["enabled"] and d["configured"]
    assert d["driver"]["kind"] == "socks"
    ins = {i["key"]: i for i in d["driver"]["inputs"]}
    assert ins["token"] == {"key": "token", "type": "password", "label": "Токен", "required": True,
                            "secret": True, "stored": True, "set": True}
    assert ins["profile"]["set"] is False
    assert ins["region"]["param"] and ins["region"]["choices"] == ["eu", "us"]
    assert ins["legacy"]["param"] is False
    assert rows["warp"]["driver"]["via"] == "amnezia"
    assert "very-secret" not in json.dumps(rows)
    assert "driver" not in rows["adguard"]


def test_an_input_is_written_private_with_the_previous_kept(api):
    client, state, runs, w = api
    r = client.post("/api/egresses/demo/input/token", json={"text": " first \r\n"})
    assert r.status_code == 200, r.text
    f = w.egress / "demo" / "token"
    assert f.read_text() == "first\n" and stat.S_IMODE(os.stat(f).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(w.egress / "demo").st_mode) == 0o700
    assert r.json() == {"ok": True, "restarted": False}            # switched off: nothing to restart
    state.setdefault("egresses", {})["demo"] = {"enabled": True}
    r = client.post("/api/egresses/demo/input/token", json={"text": "second"})
    assert r.json()["restarted"] and ["systemctl", "restart", "shunt-driver@demo.service"] in runs
    assert f.read_text() == "second\n" and (w.egress / "demo" / "token.prev").read_text() == "first\n"
    assert "second" not in r.text


def test_fptns_token_link_is_kept_and_its_target_replaced(api, tmp_path):
    client, state, runs, w = api
    etc = tmp_path / "etc-fptn"
    etc.mkdir()
    (etc / "token").write_text("old\n")
    (w.egress / "fptn").mkdir(parents=True)
    (w.egress / "fptn" / "token").symlink_to(etc / "token")
    r = client.post("/api/egresses/fptn/input/token", json={"text": "fptn:new"})
    assert r.status_code == 200, r.text
    assert (w.egress / "fptn" / "token").is_symlink()
    assert (etc / "token").read_text() == "fptn:new\n" and (etc / "token.prev").read_text() == "old\n"


@pytest.mark.parametrize("path,body,code", [
    ("/api/egresses/demo/input/region", {"text": "eu"}, 404),          # a parameter, not a stored input
    ("/api/egresses/demo/input/nope", {"text": "x"}, 404),
    ("/api/egresses/adguard/input/token", {"text": "x"}, 404),
    ("/api/egresses/demo/input/token", {"text": "   "}, 400),
    ("/api/egresses/demo/input/token", {"text": "a\nb"}, 400),           # a secret is one line
    ("/api/egresses/amnezia/input/conf", {"text": "[Interface]\n"}, 400),  # the cascade's own checks
])
def test_bad_inputs_are_refused(api, path, body, code):
    client, *_ = api
    assert client.post(path, json=body).status_code == code


def test_a_new_drivers_params_merge_and_reset(api):
    client, state, runs, w = api
    r = client.put("/api/egresses/demo/params", json={"params": {"region": "us", "mtu": 1400}})
    assert r.status_code == 200, r.text
    r = client.put("/api/egresses/demo/params", json={"params": {"mtu": None, "fast": True}})
    assert state["egresses"]["demo"]["params"] == {"region": "us", "fast": True}
    assert client.put("/api/egresses/demo/params", json={"params": {"region": "x"}}).status_code == 400
    assert client.put("/api/egresses/adguard/params", json={"params": {}}).status_code == 400


def test_enabling_a_new_driver_gives_it_an_address_and_starts_it(api):
    client, state, runs, w = api
    (w.egress / "demo").mkdir(parents=True)
    (w.egress / "demo" / "token").write_text("t\n")
    r = client.put("/api/egresses", json={"enabled": {"demo": True}})
    assert r.status_code == 200, r.text
    assert ["systemctl", "enable", "--now", "shunt-driver@demo.service"] in runs
    assert m._eg.socks(state, "demo") == ("192.168.244.14", 1093)


def test_an_unconfigured_driver_cannot_be_switched_on(api):
    client, *_ = api
    r = client.put("/api/egresses", json={"enabled": {"demo": True}})
    assert r.status_code == 400


# ── Forgetting what was uploaded ────────────────────────────────────────────

def _upload(w, ident="demo", **files):
    (w.egress / ident).mkdir(parents=True, exist_ok=True)
    for name, text in files.items():
        (w.egress / ident / name).write_text(text)


def test_forgetting_removes_every_stored_input_and_its_previous(api):
    client, state, runs, w = api
    _upload(w, token="t\n", **{"token.prev": "old\n"})
    r = client.delete("/api/egresses/demo/inputs")
    assert r.status_code == 200, r.text
    assert r.json() == {"ok": True, "removed": 2}
    assert not (w.egress / "demo").exists()
    assert runs == []                                      # it was off: nothing to stop
    rows = {e["id"]: e for e in client.get("/api/egresses").json()["egresses"]}
    assert not rows["demo"]["configured"]


def test_a_switched_on_egress_is_switched_off_first(api):
    client, state, runs, w = api
    _upload(w, token="t\n")
    state.setdefault("egresses", {})["demo"] = {"enabled": True}
    r = client.delete("/api/egresses/demo/inputs")
    assert r.status_code == 200, r.text
    assert state["egresses"]["demo"]["enabled"] is False
    assert ["systemctl", "disable", "--now", "shunt-driver@demo.service"] in runs


def test_the_egress_carrying_the_house_is_left_alone(api):
    client, state, runs, w = api
    _upload(w, token="t\n")
    state.setdefault("egresses", {})["demo"] = {"enabled": True}
    state["egress_active"] = "demo"
    r = client.delete("/api/egresses/demo/inputs")
    assert r.status_code == 400 and "трафик дома" in r.json()["detail"]
    assert (w.egress / "demo" / "token").exists() and runs == []


def test_the_last_egress_switched_on_is_left_alone(api):
    client, state, runs, w = api
    _upload(w, token="t\n")
    state["adguard"]["enabled"] = False
    state.setdefault("egresses", {})["demo"] = {"enabled": True}
    state["egress_active"] = None
    r = client.delete("/api/egresses/demo/inputs")
    # The only egress on is the one the house goes through.
    assert r.status_code == 400
    assert state["egresses"]["demo"]["enabled"] is True
    assert (w.egress / "demo" / "token").exists() and runs == []


def test_a_link_is_dropped_not_the_file_it_names(api, tmp_path):
    client, state, runs, w = api
    target = tmp_path / "elsewhere"
    target.write_text("keep\n")
    (w.egress / "demo").mkdir(parents=True)
    (w.egress / "demo" / "token").symlink_to(target)
    assert client.delete("/api/egresses/demo/inputs").status_code == 200
    assert not (w.egress / "demo" / "token").is_symlink() and target.read_text() == "keep\n"


@pytest.mark.parametrize("ident,code", [("adguard", 404), ("warp", 404), ("nope", 404), ("fptn", 400)])
def test_only_a_drivers_own_uploads_can_be_forgotten(api, ident, code):
    client, *_ = api
    assert client.delete("/api/egresses/%s/inputs" % ident).status_code == code


def test_the_carrier_of_the_house_egress_is_left_alone(api):
    # WARP carries the house and rides AmneziaWG: deleting AmneziaWG's
    # config would stop WARP's carrier and cut the house off.
    client, state, runs, w = api
    (w.egress / "amnezia").mkdir(parents=True)
    (w.egress / "amnezia" / "awg.conf").write_text("[Interface]\n")
    state.setdefault("egresses", {}).update(amnezia={"enabled": True}, warp={"enabled": True})
    state["egress_active"] = "warp"
    r = client.delete("/api/egresses/amnezia/inputs")
    assert r.status_code == 400 and "трафик дома" in r.json()["detail"]
    assert (w.egress / "amnezia" / "awg.conf").exists() and runs == []
    assert state["egresses"]["amnezia"]["enabled"] is True
