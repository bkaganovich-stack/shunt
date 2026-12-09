#!/usr/bin/env python3
"""
manifest.py: the maintainer's side of the signed component manifest.

    tools/manifest.py pack <driver dir> --version V [-o dist/]
        Check a driver directory with the runner's validator and pack it as
        <id>-<V>.tar.gz, byte-for-byte reproducible. Prints its sha256.
    tools/manifest.py set-driver <archive> --version V --url URL
                                [--requires SHUNT_VERSION] [--label TEXT] [--summary TEXT]
        Name the archive in components/manifest.json and bump the serial.
    tools/manifest.py set-component <name> --version V --branch B [--known SHA256=V ...]
        Record a vetted component version (component-updates stage 1). --known
        names a binary by its sha256 when the binary cannot say its version.
    tools/manifest.py drop-driver <id>
        Withdraw a driver from the manifest and bump the serial.
    tools/manifest.py sign [--key ~/.ssh/shunt_manifest_ed25519.pub]
        Sign components/manifest.json into manifest.json.sig. With the public
        key as --key, ssh-keygen asks ssh-agent, so the private key and its
        passphrase never pass through this script.
    tools/manifest.py verify
        Check the signature against packaging/allowed_signers, exactly as a
        gateway does, plus the structure.

The archive is uploaded to a release before the manifest that names it is
pushed: a gateway that sees the manifest first would fail the download, not
install something else, but the window is pointless.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src" / "scripts"))
import driver_store as ds  # noqa: E402
import egress_run as r  # noqa: E402

MANIFEST = ROOT / "components" / "manifest.json"
SIG = MANIFEST.with_name("manifest.json.sig")
ALLOWED = ROOT / "packaging" / "allowed_signers"
KEY = Path.home() / ".ssh" / "shunt_manifest_ed25519.pub"


def pack(src: Path, outdir: Path, version: str) -> Path:
    ident = src.name
    r.load(ident, src.parent)           # raises Invalid with every problem
    if not ds.VER_RE.match(version):
        raise SystemExit("%r: not a version" % version)
    files = sorted(p for p in src.iterdir() if p.is_file() and not p.name.startswith("."))
    for p in files:
        if not ds.FILE_RE.match(p.name):
            raise SystemExit("%s: not a name a driver archive may carry" % p.name)
    for p in src.iterdir():
        if p.is_dir() and p.name != "__pycache__":
            raise SystemExit("%s: a driver is flat; no subdirectories" % p)
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as tf:
        def add(name, data=None, mode=0o755, kind=tarfile.REGTYPE):
            ti = tarfile.TarInfo(name)
            ti.type, ti.mode, ti.mtime = kind, mode, 0
            ti.uid = ti.gid = 0
            ti.uname = ti.gname = "root"
            ti.size = len(data) if data is not None else 0
            tf.addfile(ti, io.BytesIO(data) if data is not None else None)
        add(ident, kind=tarfile.DIRTYPE)
        for p in files:
            add("%s/%s" % (ident, p.name), p.read_bytes(), 0o755 if p.name in ds.EXEC else 0o644)
    gz = io.BytesIO()
    with gzip.GzipFile(fileobj=gz, mode="wb", mtime=0, filename="") as g:
        g.write(raw.getvalue())
    outdir.mkdir(parents=True, exist_ok=True)
    out = outdir / ("%s-%s.tar.gz" % (ident, version))
    out.write_bytes(gz.getvalue())
    return out


def load_manifest() -> dict:
    try:
        return json.loads(MANIFEST.read_text())
    except FileNotFoundError:
        return {"serial": 0, "issued": "", "components": {}, "drivers": {}}


def save_manifest(m: dict) -> None:
    m["serial"] = int(m.get("serial", 0)) + 1
    m["issued"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    m.setdefault("components", {})
    m.setdefault("drivers", {})
    errs = ds.check_shape(m)
    if errs:
        raise SystemExit("refusing to write a malformed manifest:\n  " + "\n  ".join(errs))
    MANIFEST.parent.mkdir(parents=True, exist_ok=True)
    MANIFEST.write_text(json.dumps(m, indent=2, sort_keys=True) + "\n")
    if SIG.exists():
        SIG.unlink()            # the old signature no longer covers these bytes
    print("serial %d; now run: tools/manifest.py sign" % m["serial"])


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("pack")
    p.add_argument("dir", type=Path)
    p.add_argument("--version", required=True)
    p.add_argument("-o", "--out", type=Path, default=ROOT / "dist")
    p = sub.add_parser("set-driver")
    p.add_argument("archive", type=Path)
    p.add_argument("--version", required=True)
    p.add_argument("--url", required=True)
    p.add_argument("--requires")
    p.add_argument("--label")
    p.add_argument("--summary")
    p = sub.add_parser("set-component")
    p.add_argument("name")
    p.add_argument("--version", required=True)
    p.add_argument("--branch", required=True)
    p.add_argument("--known", action="append", default=[])
    p = sub.add_parser("drop-driver")
    p.add_argument("id")
    p = sub.add_parser("sign")
    p.add_argument("--key", type=Path, default=KEY)
    sub.add_parser("verify")
    a = ap.parse_args(argv)

    if a.cmd == "pack":
        try:
            out = pack(a.dir.resolve(), a.out, a.version)
        except r.Invalid as e:
            raise SystemExit(str(e))
        print("%s  %s" % (hashlib.sha256(out.read_bytes()).hexdigest(), out))
    elif a.cmd == "set-driver":
        blob = a.archive.read_bytes()
        ident = a.archive.name.split("-")[0].removesuffix(".tar.gz")
        with tarfile.open(fileobj=io.BytesIO(blob)) as tf:
            heads = {n.split("/")[0] for n in tf.getnames()}
        if heads != {ident}:
            raise SystemExit("%s: expected one top directory %s/, found %s" % (a.archive, ident, sorted(heads)))
        m = load_manifest()
        e = {"version": a.version, "url": a.url, "sha256": hashlib.sha256(blob).hexdigest(), "size": len(blob)}
        for k in ("requires", "label", "summary"):
            if getattr(a, k):
                e[k] = getattr(a, k)
        m.setdefault("drivers", {})[ident] = e
        save_manifest(m)
    elif a.cmd == "set-component":
        m = load_manifest()
        old = m.setdefault("components", {}).get(a.name, {})
        e = {"version": a.version, "branch": a.branch}
        known = dict(old.get("known", {}))
        for k in a.known:
            h, _, v = k.partition("=")
            known[h.lower()] = v
        if known:
            e["known"] = known
        if "amd64" in old and old.get("version") == a.version:
            e["amd64"] = old["amd64"]
        m["components"][a.name] = e
        save_manifest(m)
    elif a.cmd == "drop-driver":
        m = load_manifest()
        if m.get("drivers", {}).pop(a.id, None) is None:
            raise SystemExit("%s is not in the manifest" % a.id)
        save_manifest(m)
    elif a.cmd == "sign":
        if not a.key.exists():
            raise SystemExit("%s not found" % a.key)
        if SIG.exists():
            SIG.unlink()        # ssh-keygen will not overwrite it
        rc = subprocess.run(["ssh-keygen", "-Y", "sign", "-f", str(a.key), "-n", ds.NAMESPACE,
                             str(MANIFEST)]).returncode
        if rc:
            return rc
        print("signed: %s" % SIG.relative_to(ROOT))
        return main(["verify"])
    elif a.cmd == "verify":
        try:
            m = ds.verify(MANIFEST.read_bytes(), SIG.read_bytes(), ALLOWED)
        except FileNotFoundError as e:
            raise SystemExit(str(e))
        except ds.Refused as e:
            raise SystemExit("bad: %s" % e)
        print("ok   serial %d, issued %s, drivers: %s" % (m["serial"], m["issued"],
                                                        ", ".join(sorted(m["drivers"])) or "none"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
