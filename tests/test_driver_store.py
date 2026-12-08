"""
driver_store.py: the signed manifest, and drivers installed only from it.

The signature tests use a real ed25519 key made for the test run and the real
ssh-keygen, because the point is that ssh-keygen -Y verify says yes or no.
"""
import copy
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src" / "scripts"))
sys.path.insert(0, str(ROOT / "tools"))
import driver_store as ds  # noqa: E402
import egress_run as r  # noqa: E402

pytestmark = pytest.mark.skipif(shutil.which("ssh-keygen") is None, reason="needs ssh-keygen")


@pytest.fixture(scope="module")
def key(tmp_path_factory):
    d = tmp_path_factory.mktemp("key")
    k = d / "k"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "test", "-f", str(k)], check=True)
    allowed = d / "allowed_signers"
    allowed.write_text("%s namespaces=\"%s\" %s" % (ds.PRINCIPAL, ds.NAMESPACE, (d / "k.pub").read_text()))
    other = d / "o"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "other", "-f", str(other)], check=True)
    return k, allowed, other


def sign(key_path, data: bytes, ns=ds.NAMESPACE) -> bytes:
    p = subprocess.run(["ssh-keygen", "-q", "-Y", "sign", "-f", str(key_path), "-n", ns],
                       input=data, capture_output=True, check=True)
    return p.stdout


def blob(m) -> bytes:
    return (json.dumps(m, indent=2, sort_keys=True) + "\n").encode()


@pytest.fixture
def store(tmp_path, monkeypatch, key):
    k, allowed, _ = key
    cfg = tmp_path / "config"
    cfg.mkdir()
    root = tmp_path / "drivers"
    root.mkdir()
    monkeypatch.setattr(ds, "ALLOWED", allowed)
    monkeypatch.setattr(ds, "ACCEPTED", cfg / "manifest.json")
    monkeypatch.setattr(ds, "ACCEPTED_SIG", cfg / "manifest.json.sig")
    monkeypatch.setattr(ds, "RECORD", cfg / "drivers-signed.json")
    monkeypatch.setattr(ds, "HIGH", cfg / "manifest-serial.json")
    monkeypatch.setattr(ds, "LOCK", cfg / "driver-store.lock")
    monkeypatch.setattr(r, "DRIVERS", root)
    return root


DRIVER = {
    "id": "socksx", "label": "Test SOCKS", "kind": "socks", "contract": 1,
    "client": {"exec": ["{driver}/client"], "ready": {"listen": "127.0.0.1:1080", "timeout": 30}},
    "endpoints": ["192.0.2.1"],
}


def archive(ident="socksx", files=None, extra=()) -> bytes:
    files = files if files is not None else {
        "driver.json": json.dumps(dict(DRIVER, id=ident)).encode(),
        "client": b"#!/bin/sh\nexit 0\n",
        "README.md": b"test\n",
    }
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w:gz") as tf:
        ti = tarfile.TarInfo(ident)
        ti.type = tarfile.DIRTYPE
        tf.addfile(ti)
        for name, data in files.items():
            ti = tarfile.TarInfo("%s/%s" % (ident, name))
            ti.size, ti.mode = len(data), 0o777
            tf.addfile(ti, io.BytesIO(data))
        for ti, data in extra:
            tf.addfile(ti, io.BytesIO(data) if data is not None else None)
    return raw.getvalue()


def manifest(serial=1, **drivers):
    return {"serial": serial, "issued": "2026-12-08T00:00:00Z", "components": {}, "drivers": drivers}


def entry(data: bytes, version="1.0", **kw):
    return dict({"version": version, "url": "https://example.invalid/x.tar.gz",
                 "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}, **kw)


def getter(files: dict):
    def get(url, limit, timeout=30):
        return files[url]
    return get


def not_packaged(ident, root=None):
    return False


def _r_client_listen_ok():
    """The test driver must be one the runner accepts, or every test lies."""
    assert r.validate(DRIVER) == [], r.validate(DRIVER)


def test_the_test_driver_is_valid():
    _r_client_listen_ok()


# ── signature and serial ────────────────────────────────────────────────────

def test_a_good_signature_is_accepted(store, key):
    data = blob(manifest())
    m = ds.verify(data, sign(key[0], data))
    assert m["serial"] == 1 and m["drivers"] == {}


def test_one_changed_byte_is_refused(store, key):
    data = blob(manifest())
    sig = sign(key[0], data)
    with pytest.raises(ds.Refused, match="signature"):
        ds.verify(data.replace(b'"serial": 1', b'"serial": 2'), sig)


def test_another_key_is_refused(store, key):
    data = blob(manifest())
    with pytest.raises(ds.Refused, match="signature"):
        ds.verify(data, sign(key[2], data))


def test_a_signature_for_another_purpose_is_refused(store, key):
    data = blob(manifest())
    with pytest.raises(ds.Refused, match="signature"):
        ds.verify(data, sign(key[0], data, ns="file"))


def test_no_key_in_allowed_signers_is_a_clear_refusal(store, key, tmp_path, monkeypatch):
    empty = tmp_path / "empty"
    empty.write_text("# no key yet\n")
    monkeypatch.setattr(ds, "ALLOWED", empty)
    data = blob(manifest())
    with pytest.raises(ds.Refused, match="no signing key"):
        ds.verify(data, sign(key[0], data))


def test_signed_but_malformed_is_refused(store, key):
    data = blob({"serial": 0, "issued": 1, "drivers": {"Bad!": {}}})
    with pytest.raises(ds.Refused, match="malformed"):
        ds.verify(data, sign(key[0], data))


def test_shape_checks_each_driver_entry():
    errs = ds.check_shape(manifest(x1={"version": "1", "url": "http://a", "sha256": "AB", "size": 0, "what": 1}))
    text = "\n".join(errs)
    for word in ("url", "sha256", "size", "unknown what"):
        assert word in text


def test_an_older_serial_is_a_replay(store, key):
    for serial in (5, 4):
        data = blob(manifest(serial))
        if serial == 5:
            ds.accept(data, sign(key[0], data))
        else:
            with pytest.raises(ds.Refused, match="older"):
                ds.accept(data, sign(key[0], data))
    assert ds.accepted()["serial"] == 5


def test_the_same_serial_must_be_the_same_bytes(store, key):
    a = blob(manifest(3))
    ds.accept(a, sign(key[0], a))
    ds.accept(a, sign(key[0], a))           # the same manifest again: fine
    b = blob(dict(manifest(3), issued="2026-12-09T00:00:00Z"))
    with pytest.raises(ds.Refused, match="other contents"):
        ds.accept(b, sign(key[0], b))


def test_a_newer_serial_replaces_the_accepted_one(store, key):
    for serial in (1, 2):
        data = blob(manifest(serial))
        ds.accept(data, sign(key[0], data))
    assert ds.accepted()["serial"] == 2


def test_a_tampered_accepted_copy_is_not_trusted(store, key):
    data = blob(manifest(7))
    ds.accept(data, sign(key[0], data))
    ds.ACCEPTED.write_bytes(data.replace(b"7", b"8"))
    assert ds.accepted() is None


def test_fetch_reads_the_manifest_and_its_signature(store, key):
    data = blob(manifest(2))
    m = ds.fetch("https://h/m.json", get=getter({"https://h/m.json": data,
                                                  "https://h/m.json.sig": sign(key[0], data)}))
    assert m["serial"] == 2 and ds.accepted()["serial"] == 2


def test_a_failed_fetch_is_a_refusal_not_a_crash(store):
    def get(url, limit, timeout=30):
        raise OSError("no route")
    with pytest.raises(ds.Refused, match="cannot fetch"):
        ds.fetch("https://h/m.json", get=get)


# ── versions ────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("have,need,ok", [
    ("2.34.0", "2.34.0~beta10", True),
    ("2.34.0~beta10", "2.34.0~beta9", True),
    ("2.34.0~beta9", "2.34.0~beta10", False),
    ("2.33.6", "2.34.0~beta1", False),
    ("2.34.0", "2.34.0", True),
    ("2.35.0", "2.34.10", True),
])
def test_versions_order_like_debian(have, need, ok):
    assert ds.newer_or_equal(have, need) is ok


# ── archives ────────────────────────────────────────────────────────────────

def test_unpack_keeps_only_files_and_sets_modes(tmp_path):
    ds.unpack(archive(), "socksx", tmp_path)
    d = tmp_path / "socksx"
    assert sorted(p.name for p in d.iterdir()) == ["README.md", "client", "driver.json"]
    assert (d / "client").stat().st_mode & 0o777 == 0o755
    assert (d / "README.md").stat().st_mode & 0o777 == 0o644


@pytest.mark.parametrize("name,kind", [
    ("socksx/link", tarfile.SYMTYPE),
    ("socksx/hard", tarfile.LNKTYPE),
    ("socksx/../evil", tarfile.REGTYPE),
    ("/etc/evil", tarfile.REGTYPE),
    ("other/driver.json", tarfile.REGTYPE),
    ("socksx/sub/file", tarfile.REGTYPE),
    ("socksx/sub", tarfile.DIRTYPE),
    ("socksx/dev", tarfile.CHRTYPE),
    ("socksx/.hidden", tarfile.REGTYPE),
])
def test_unpack_refuses_anything_but_flat_files(tmp_path, name, kind):
    ti = tarfile.TarInfo(name)
    ti.type = kind
    ti.linkname = "/etc/shadow" if kind in (tarfile.SYMTYPE, tarfile.LNKTYPE) else ""
    data = b"x" if kind == tarfile.REGTYPE else None
    if data:
        ti.size = 1
    with pytest.raises(ds.Refused):
        ds.unpack(archive(extra=[(ti, data)]), "socksx", tmp_path)
    assert not (tmp_path.parent / "evil").exists()


def test_unpack_refuses_an_archive_without_a_manifest(tmp_path):
    with pytest.raises(ds.Refused, match="driver.json"):
        ds.unpack(archive(files={"client": b"x"}), "socksx", tmp_path)


def test_unpack_refuses_garbage(tmp_path):
    with pytest.raises(ds.Refused, match="gzip"):
        ds.unpack(b"not an archive", "socksx", tmp_path)


# ── install, update, remove ─────────────────────────────────────────────────

def test_install_puts_the_named_driver_in_place(store):
    a = archive()
    m = manifest(socksx=entry(a))
    res = ds.install("socksx", m, get=getter({"https://example.invalid/x.tar.gz": a}),
                     have="2.34.0", is_packaged=not_packaged)
    assert res == {"id": "socksx", "version": "1.0", "label": "Test SOCKS", "updated": False}
    assert r.load("socksx", store)["label"] == "Test SOCKS"
    assert ds.record()["socksx"]["sha256"] == m["drivers"]["socksx"]["sha256"]
    assert ds.origin("socksx", store, not_packaged) == "signed"
    assert [p.name for p in store.iterdir()] == ["socksx"]       # no staging left behind


def test_install_refuses_what_the_manifest_does_not_name(store):
    with pytest.raises(ds.Refused, match="does not name"):
        ds.install("socksx", manifest(), get=getter({}), have="2.34.0", is_packaged=not_packaged)


def test_install_without_a_verified_manifest_is_refused(store):
    with pytest.raises(ds.Refused, match="no verified manifest"):
        ds.install("socksx", None, get=getter({}), is_packaged=not_packaged)


def test_install_refuses_a_download_with_another_checksum(store):
    a = archive()
    m = manifest(socksx=entry(a))
    with pytest.raises(ds.Refused, match="sha256"):
        ds.install("socksx", m, get=getter({"https://example.invalid/x.tar.gz": a + b"\0"}),
                   have="2.34.0", is_packaged=not_packaged)
    assert not (store / "socksx").exists()


def test_install_refuses_a_driver_the_runner_rejects(store):
    bad = archive(files={"driver.json": json.dumps(dict(DRIVER, kind="nope")).encode()})
    m = manifest(socksx=entry(bad))
    with pytest.raises(ds.Refused, match="runner"):
        ds.install("socksx", m, get=getter({"https://example.invalid/x.tar.gz": bad}),
                   have="2.34.0", is_packaged=not_packaged)
    assert not (store / "socksx").exists()


def test_install_refuses_an_archive_for_another_id(store):
    a = archive("othery")
    m = manifest(socksx=entry(a))
    with pytest.raises(ds.Refused):
        ds.install("socksx", m, get=getter({"https://example.invalid/x.tar.gz": a}),
                   have="2.34.0", is_packaged=not_packaged)


def test_install_never_touches_a_driver_shipped_with_shunt(store):
    (store / "socksx").mkdir()
    (store / "socksx" / "driver.json").write_text(json.dumps(DRIVER))
    a = archive()
    with pytest.raises(ds.Refused, match="ships with Shunt"):
        ds.install("socksx", manifest(socksx=entry(a)), get=getter({}), have="2.34.0",
                   is_packaged=lambda i, root=None: True)


def test_install_never_touches_a_driver_placed_by_hand(store):
    (store / "socksx").mkdir()
    (store / "socksx" / "driver.json").write_text(json.dumps(DRIVER))
    a = archive()
    with pytest.raises(ds.Refused, match="not from the manifest"):
        ds.install("socksx", manifest(socksx=entry(a)), get=getter({}), have="2.34.0",
                   is_packaged=not_packaged)


def test_install_refuses_a_driver_that_needs_a_newer_shunt(store):
    a = archive()
    m = manifest(socksx=entry(a, requires="2.35.0"))
    with pytest.raises(ds.Refused, match="needs Shunt 2.35.0"):
        ds.install("socksx", m, get=getter({}), have="2.34.0~beta10", is_packaged=not_packaged)


def test_update_replaces_the_files_and_restarts_a_running_driver(store):
    url = "https://example.invalid/x.tar.gz"
    a = archive()
    ds.install("socksx", manifest(socksx=entry(a)), get=getter({url: a}), have="2.34.0",
               is_packaged=not_packaged)
    (store / "socksx" / "stale").write_text("from 1.0")
    b = archive(files={"driver.json": json.dumps(dict(DRIVER, label="Test SOCKS 2")).encode(),
                       "client": b"#!/bin/sh\nexit 0\n"})
    calls = []
    res = ds.install("socksx", manifest(2, socksx=entry(b, "2.0")), get=getter({url: b}),
                     have="2.34.0", is_packaged=not_packaged, restart=lambda *a: calls.append(a))
    assert res["updated"] and res["version"] == "2.0"
    assert not (store / "socksx" / "stale").exists()
    assert r.load("socksx", store)["label"] == "Test SOCKS 2"
    assert calls == [("try-restart", "shunt-driver@socksx.service")]
    assert ds.record()["socksx"]["version"] == "2.0"


def test_a_failed_update_leaves_the_installed_driver_as_it_was(store):
    url = "https://example.invalid/x.tar.gz"
    a = archive()
    ds.install("socksx", manifest(socksx=entry(a)), get=getter({url: a}), have="2.34.0",
               is_packaged=not_packaged)
    before = sorted((p.name, p.read_bytes()) for p in (store / "socksx").iterdir())
    bad = archive(files={"driver.json": b"{"})
    with pytest.raises(ds.Refused):
        ds.install("socksx", manifest(2, socksx=entry(bad, "2.0")), get=getter({url: bad}),
                   have="2.34.0", is_packaged=not_packaged, restart=lambda *a: 1 / 0)
    assert sorted((p.name, p.read_bytes()) for p in (store / "socksx").iterdir()) == before
    assert ds.record()["socksx"]["version"] == "1.0"


def test_offered_says_what_installing_would_do(store):
    url = "https://example.invalid/x.tar.gz"
    a = archive()
    ds.install("socksx", manifest(socksx=entry(a)), get=getter({url: a}), have="2.34.0",
               is_packaged=not_packaged)
    (store / "byhand").mkdir()
    (store / "byhand" / "driver.json").write_text("{}")
    m = manifest(3, socksx=entry(a), newone=entry(a, "1"), later=entry(a, "1", requires="9.0"),
                 byhand=entry(a, "1"))
    states = {x["id"]: x["state"] for x in ds.offered(m, store, "2.34.0", not_packaged)}
    assert states == {"socksx": "current", "newone": "available", "later": "needs-shunt", "byhand": "local"}
    m["drivers"]["socksx"] = entry(archive(files={"driver.json": json.dumps(DRIVER).encode()}), "1.1")
    assert ds.offered(m, store, "2.34.0", not_packaged)[-1]["state"] == "update"


def test_remove_takes_away_only_what_it_installed(store):
    url = "https://example.invalid/x.tar.gz"
    a = archive()
    ds.install("socksx", manifest(socksx=entry(a)), get=getter({url: a}), have="2.34.0",
               is_packaged=not_packaged)
    with pytest.raises(ds.Refused, match="running"):
        ds.remove("socksx", is_packaged=not_packaged, active=lambda i: True)
    ds.remove("socksx", is_packaged=not_packaged, active=lambda i: False)
    assert not (store / "socksx").exists() and "socksx" not in ds.record()
    (store / "byhand").mkdir()
    (store / "byhand" / "driver.json").write_text("{}")
    with pytest.raises(ds.Refused, match="not installed from the manifest"):
        ds.remove("byhand", is_packaged=not_packaged, active=lambda i: False)
    assert (store / "byhand").exists()


# ── the maintainer's side ───────────────────────────────────────────────────

def test_pack_is_reproducible_and_installs(store, tmp_path):
    import manifest as tool
    src = tmp_path / "src" / "socksx"
    src.mkdir(parents=True)
    (src / "driver.json").write_text(json.dumps(DRIVER))
    (src / "client").write_text("#!/bin/sh\nexit 0\n")
    one = tool.pack(src, tmp_path / "a", "1.0").read_bytes()
    os.utime(src / "client", (1, 1))
    two = tool.pack(src, tmp_path / "b", "1.0").read_bytes()
    assert one == two
    res = ds.install("socksx", manifest(socksx=entry(one)), get=getter({"https://example.invalid/x.tar.gz": one}),
                     have="2.34.0", is_packaged=not_packaged)
    assert res["version"] == "1.0"
    assert (store / "socksx" / "client").stat().st_mode & 0o777 == 0o755


def test_pack_refuses_a_driver_the_runner_rejects(tmp_path):
    import manifest as tool
    src = tmp_path / "socksx"
    src.mkdir()
    (src / "driver.json").write_text(json.dumps(dict(DRIVER, contract=9)))
    with pytest.raises(r.Invalid):
        tool.pack(src, tmp_path / "out", "1.0")


def test_the_repository_manifest_verifies_against_the_shipped_key():
    """What a gateway will fetch must pass what a gateway will check."""
    allowed = ROOT / "packaging" / "allowed_signers"
    mf = ROOT / "components" / "manifest.json"
    if not mf.exists():
        pytest.skip("no manifest in the repository yet")
    m = ds.verify(mf.read_bytes(), mf.with_name("manifest.json.sig").read_bytes(), allowed)
    assert m["serial"] >= 1


def test_the_build_ships_the_key_and_refuses_to_build_without_one():
    text = (ROOT / "packaging" / "build.sh").read_text()
    assert "usr/share/shunt/allowed_signers" in text
    assert "allowed_signers has no key" in text
    assert ds.ALLOWED == Path("/usr/share/shunt/allowed_signers") or "SHUNT_ALLOWED_SIGNERS" in os.environ


# ── the web API ─────────────────────────────────────────────────────────────

@pytest.fixture
def web(store, key, monkeypatch):
    sys.path.insert(0, str(ROOT / "src" / "web"))
    from fastapi.testclient import TestClient
    import main as m
    state = copy.deepcopy(m.DEFAULT_SETTINGS)
    monkeypatch.setattr(m, "load_settings", lambda: copy.deepcopy(state))
    monkeypatch.setattr(ds, "packaged", not_packaged)
    m._signed_cache.update(t=0.0, body=None)
    m.app.dependency_overrides[m.auth_dep] = lambda: "test"
    yield TestClient(m.app), m, state
    m.app.dependency_overrides.clear()


def test_api_lists_what_the_verified_manifest_offers(web, key, monkeypatch):
    client, m, _ = web
    a = archive()
    data = blob(manifest(4, socksx=entry(a, label="Test SOCKS")))
    monkeypatch.setattr(ds, "_get", getter({ds.manifest_url(): data, ds.manifest_url() + ".sig": sign(key[0], data)}))
    monkeypatch.setattr(ds.fetch, "__defaults__", (None, ds._get))
    d = client.get("/api/drivers/signed?refresh=true").json()
    assert d["error"] is None and d["serial"] == 4
    assert [(x["id"], x["state"]) for x in d["drivers"]] == [("socksx", "available")]


def test_api_reports_a_bad_signature_and_keeps_the_accepted_list(web, key, monkeypatch):
    client, m, _ = web
    good = blob(manifest(4))
    ds.accept(good, sign(key[0], good))
    bad = blob(manifest(5))
    monkeypatch.setattr(ds.fetch, "__defaults__", (None, getter({ds.manifest_url(): bad,
                                                                ds.manifest_url() + ".sig": sign(key[2], bad)})))
    d = client.get("/api/drivers/signed?refresh=true").json()
    assert "signature" in d["error"] and d["serial"] == 4


def test_api_install_refusal_is_a_400_with_the_reason(web, key, monkeypatch):
    client, m, _ = web
    data = blob(manifest(4))
    monkeypatch.setattr(ds.fetch, "__defaults__", (None, getter({ds.manifest_url(): data,
                                                                ds.manifest_url() + ".sig": sign(key[0], data)})))
    r_ = client.post("/api/drivers/socksx/install")
    assert r_.status_code == 400 and "does not name" in r_.json()["detail"]


def test_api_will_not_remove_a_driver_that_is_on(web, monkeypatch):
    client, m, state = web
    state.setdefault("egresses", {})["socksx"] = {"enabled": True}
    monkeypatch.setattr(m._eg, "enabled", lambda s, i, *a: True)
    r_ = client.delete("/api/drivers/socksx")
    assert r_.status_code == 400


def test_a_beta_reads_the_beta_branch_and_a_release_reads_main(monkeypatch):
    monkeypatch.delenv("SHUNT_MANIFEST_URL", raising=False)
    monkeypatch.setattr(ds, "shunt_version", lambda: "2.34.0~beta10")
    assert "/beta/components/manifest.json" in ds.manifest_url()
    monkeypatch.setattr(ds, "shunt_version", lambda: "2.34.0")
    assert "/main/components/manifest.json" in ds.manifest_url()


def test_a_write_cut_short_still_refuses_an_older_manifest(store, key):
    """The pair no longer verifying must not reset the serial check."""
    five = blob(manifest(5))
    ds.accept(five, sign(key[0], five))
    ds.ACCEPTED_SIG.write_bytes(b"cut short")        # as if the pair were half written
    assert ds.accepted() is None
    one = blob(manifest(1))
    with pytest.raises(ds.Refused, match="older"):
        ds.accept(one, sign(key[0], one))
    other5 = blob(dict(manifest(5), issued="2026-12-09T00:00:00Z"))
    with pytest.raises(ds.Refused, match="other contents"):
        ds.accept(other5, sign(key[0], other5))
    ds.accept(five, sign(key[0], five))              # the same one repairs the pair
    assert ds.accepted()["serial"] == 5


def test_concurrent_installs_keep_both_in_the_record(store):
    import threading
    a, b = archive(), archive("socksy")
    m = manifest(socksx=entry(a), socksy=dict(entry(b), url="https://example.invalid/y.tar.gz"))
    files = {"https://example.invalid/x.tar.gz": a, "https://example.invalid/y.tar.gz": b}
    orig = ds.record

    def slow_record():
        d = orig()
        time.sleep(0.05)              # widen the read-modify-write window
        return d
    ds_record = slow_record
    import unittest.mock as um
    with um.patch.object(ds, "record", ds_record):
        errs = []

        def go(i):
            try:
                ds.install(i, m, get=getter(files), have="2.34.0", is_packaged=not_packaged)
            except Exception as e:      # pragma: no cover - the assertion reports it
                errs.append(e)
        ts = [threading.Thread(target=go, args=(i,)) for i in ("socksx", "socksy")]
        [t.start() for t in ts]
        [t.join() for t in ts]
    assert errs == []
    assert sorted(ds.record()) == ["socksx", "socksy"]


def test_updating_a_port_driver_restarts_its_carrier(store):
    url = "https://example.invalid/x.tar.gz"
    port = {"id": "warpy", "label": "Port", "kind": "port", "contract": 1,
            "port": {"host": "amnezia", "port": 1099, "via": {"socks": "10.99.0.2:40001"}}}
    assert r.validate(port) == []
    a = archive("warpy", files={"driver.json": json.dumps(port).encode()})
    calls = []
    ds.install("warpy", manifest(warpy=entry(a)), get=getter({url: a}), have="2.34.0",
               is_packaged=not_packaged, restart=lambda *x: calls.append(x))
    assert calls == []                # a new driver is off: nothing restarts
    b = archive("warpy", files={"driver.json": json.dumps(dict(port, label="Port 2")).encode()})
    ds.install("warpy", manifest(2, warpy=entry(b, "2")), get=getter({url: b}), have="2.34.0",
               is_packaged=not_packaged, restart=lambda *x: calls.append(x))
    assert calls == [("try-restart", "shunt-driver@amnezia.service")]
