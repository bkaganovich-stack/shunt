"""
components.py: the component version check (component-updates, stage 1).
"""
import hashlib
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src" / "web"))
sys.path.insert(0, str(ROOT / "src" / "scripts"))
import components as c  # noqa: E402
import driver_store as ds  # noqa: E402

# What each binary printed on the gateway on 2026-12-08.
OUTPUT = {
    "xray": "Xray 26.11.9 (Xray, Penetrates Everything.) 676eaf6 (go1.27.3 linux/amd64)\n"
            "A unified platform for anti-censorship.\n",
    "sing-box": "sing-box version 1.14.8\n\nEnvironment: go1.26.11 linux/amd64\n",
    "trusttunnel": "trusttunnel_client 1.1.12\n",
    "awg": "amneziawg-tools v3.1.20260812 - https://amnezia.org\n",
    "adguardvpn-cli": "AdGuard VPN CLI v1.8.3\n",
}
AWG_GO = b"amneziawg-go binary"


def fake_run(outputs):
    def run(argv):
        if argv[0] == "dpkg-query":
            return outputs.get("fptn")
        for name, spec in c.COMPONENTS.items():
            if spec.get("cmd") == argv:
                return outputs.get(name)
        return None
    return run


def fake_read(path):
    if path.endswith("amneziawg-go"):
        return AWG_GO
    raise FileNotFoundError(path)


MANIFEST = {"serial": 2, "issued": "x", "drivers": {}, "components": {
    "xray": {"version": "26.11.9", "branch": "26"},
    "sing-box": {"version": "1.14.8", "branch": "1.14"},
    "trusttunnel": {"version": "1.1.12", "branch": "1.1"},
    "amneziawg-go": {"version": "3.1.20261116", "branch": "3.1",
                     "known": {hashlib.sha256(AWG_GO).hexdigest(): "3.1.20261116"}},
    "awg": {"version": "3.1.20260812", "branch": "3.1"},
}}

UPSTREAM = {
    "XTLS/Xray-core/releases/latest": {"tag_name": "v26.11.9", "html_url": "https://x/r"},
    "SagerNet/sing-box/releases/latest": {"tag_name": "v1.14.9", "html_url": "https://x/s"},
    "TrustTunnel/TrustTunnelClient/releases/latest": {"tag_name": "v1.3.0", "html_url": "https://x/t"},
    "amnezia-vpn/amneziawg-go/tags?per_page=30": [{"name": "v3.1.20261116"}, {"name": "v3.1.20260828"},
                                                   {"name": "v0.2.16-rc1"}],
    "amnezia-vpn/amneziawg-tools/tags?per_page=30": [{"name": "v3.0.20260805"}, {"name": "v3.1.20260812"}],
    "AdguardTeam/AdGuardVPNCLI/releases/latest": {"tag_name": "v1.9.0", "html_url": "https://x/a"},
    "fptn-project/fptn/releases/latest": {"tag_name": "0.4.6", "html_url": "https://x/f"},
}


def fake_api(table):
    def api(path, timeout=15):
        if path not in table:
            raise OSError("HTTP Error 404")
        return table[path]
    return api


# ── versions ────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("text,want", [
    ("v1.14.8", (1, 14, 8)),
    ("1.1.12", (1, 1, 12)),
    ("3.1.20261116", (3, 1, 20261116)),
    ("v26.11.9", (26, 11, 9)),
    ("0.4.6", (0, 4, 6)),
    ("1.15.0-beta.1", None),
    ("v0.2.16-rc1", None),
    ("", None),
    (None, None),
])
def test_parse(text, want):
    assert c.parse(text) == want


def test_versions_compare_as_numbers_not_strings():
    assert c.parse("1.14.10") > c.parse("1.14.9")
    assert c.parse("3.1.20261116") > c.parse("3.1.20260828")


@pytest.mark.parametrize("inst,vetted,up,want", [
    ("1.14.8", "1.14.8", "1.14.8", "current"),
    ("1.14.8", "1.14.9", "1.14.9", "update"),
    ("1.14.8", "1.14.8", "1.14.9", "unvetted"),
    ("1.14.8", "1.14.8", "1.15.0", "new-branch"),
    ("1.14.9", "1.14.8", "1.14.9", "current"),        # never "update" to an older vetted
    ("1.14.9", "1.14.8", None, "current"),
    ("1.14.8", None, "1.14.9", "unvetted"),
    ("1.14.8", None, None, "unknown"),                # nothing to compare with
    (None, "1.14.8", "1.14.8", "unknown"),
])
def test_state(inst, vetted, up, want):
    v = {"version": vetted, "branch": "1.14"} if vetted else None
    assert c.state(c.parse(inst), v, c.parse(up)) == want


def test_absent_is_not_an_error():
    assert c.state(None, None, (1,), present=False) == "absent"


# ── the check ───────────────────────────────────────────────────────────────

def rows(**kw):
    args = dict(run=fake_run(dict(OUTPUT, fptn="install ok installed 0.4.6")), read=fake_read,
                api=fake_api(UPSTREAM))
    args.update(kw)
    return {r["name"]: r for r in c.check(MANIFEST, **args)}


def test_check_reads_every_component_as_the_gateway_prints_it():
    r = rows()
    assert {k: v["installed"] for k, v in r.items()} == {
        "xray": "26.11.9", "sing-box": "1.14.8", "trusttunnel": "1.1.12",
        "amneziawg-go": "3.1.20261116", "awg": "3.1.20260812",
        "adguardvpn-cli": "1.8.3", "fptn": "0.4.6"}
    assert {k: v["state"] for k, v in r.items()} == {
        "xray": "current", "sing-box": "unvetted", "trusttunnel": "new-branch",
        "amneziawg-go": "current", "awg": "current",
        "adguardvpn-cli": "unvetted", "fptn": "current"}
    assert r["adguardvpn-cli"]["check_only"] and not r["xray"]["check_only"]
    assert r["sing-box"]["notes"] == "https://x/s"


def test_the_newest_tag_wins_and_prereleases_are_skipped():
    assert rows()["amneziawg-go"]["upstream"] == "3.1.20261116"
    assert rows()["awg"]["upstream"] == "3.1.20260812"


def test_an_unknown_amneziawg_go_build_is_unknown_not_current():
    r = rows(read=lambda p: b"another build")["amneziawg-go"]
    assert r["installed"] is None and r["state"] == "unknown"


def test_one_unreachable_repository_leaves_the_rest():
    table = {k: v for k, v in UPSTREAM.items() if not k.startswith("SagerNet")}
    r = rows(api=fake_api(table))
    assert "upstream" in r["sing-box"]["error"] and r["sing-box"]["state"] == "current"
    assert r["xray"]["error"] is None and r["xray"]["upstream"] == "26.11.9"


def test_missing_binaries_are_absent():
    r = rows(run=fake_run({}), read=lambda p: (_ for _ in ()).throw(FileNotFoundError(p)))
    assert all(x["state"] == "absent" for x in r.values())


def test_without_a_manifest_nothing_is_called_vetted():
    r = {x["name"]: x for x in c.check(None, run=fake_run(OUTPUT), read=fake_read, api=fake_api(UPSTREAM))}
    assert all(x["vetted"] is None for x in r.values())
    assert r["xray"]["state"] == "current" and r["sing-box"]["state"] == "unvetted"


# ── the manifest ────────────────────────────────────────────────────────────

def test_the_shipped_manifest_vets_what_the_check_knows():
    m = json.loads((ROOT / "components" / "manifest.json").read_text())
    assert ds.check_shape(m) == []
    assert set(m["components"]) <= set(c.COMPONENTS)
    for name, e in m["components"].items():
        assert not c.COMPONENTS[name].get("check_only"), name
        assert c.in_branch(c.parse(e["version"]), e["branch"]), name


def test_component_entries_are_checked():
    bad = {"serial": 1, "issued": "x", "components": {
        "xray": {"version": "26.11.9"},
        "sing-box": {"version": "1.14.8", "branch": "1.14", "known": {"nothex": "1"}},
        "awg": {"version": "1", "branch": "1", "amd64": {"url": "http://x", "sha256": "0" * 64}},
        "x": {"version": "1", "branch": "1", "extra": 1}}}
    text = "\n".join(ds.check_shape(bad))
    for frag in ("xray.branch", "sing-box.known", "awg.amd64", "unknown extra"):
        assert frag in text


def test_check_components_uses_only_a_verified_manifest(monkeypatch):
    seen = []
    monkeypatch.setattr(c, "check", lambda m, **k: seen.append(m) or [])

    def refuse():
        raise ds.Refused("manifest signature is not valid")
    monkeypatch.setattr(ds, "fetch", refuse)
    monkeypatch.setattr(ds, "accepted", lambda: None)
    out = c.check_components()
    assert out["manifest_error"] == "manifest signature is not valid" and seen == [None]


def test_the_xray_installer_is_gone():
    src = (ROOT / "src" / "web" / "main.py").read_text()
    assert "download_and_install_xray" not in src
    assert "download_and_install_xray" not in (ROOT / "src" / "web" / "features.py").read_text()
    assert "doUpdateXray" not in (ROOT / "src" / "web" / "static" / "index.html").read_text()
