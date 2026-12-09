#!/usr/bin/env python3
"""
driver-store: install egress drivers named by the signed component manifest.

    driver_store.py fetch                 fetch, verify and accept the manifest
    driver_store.py list                  what the manifest offers, and its state here
    driver_store.py install <id>          install or update a driver it names
    driver_store.py remove <id>           remove a driver installed from it

The manifest is components/manifest.json in the Shunt repository, signed with
the maintainer's key (ssh-keygen -Y sign, namespace "shunt-manifest") and read
from raw.githubusercontent.com. The gateway checks it with ssh-keygen -Y verify
against allowed_signers shipped in the package, and refuses one whose serial is
lower than the last it accepted: an old manifest cannot be replayed to bring
back a driver that a later one withdrew or replaced.

A driver archive is installed only if the accepted manifest names it, and only
if its sha256 matches the manifest's. The archive holds one directory, <id>/,
with flat regular files; it is checked by the runner's own validator before it
replaces anything. Drivers shipped in the package are dpkg's, not this
script's: it never installs over one or removes one.

The format and the reasons are in docs/plans/2026-12-08-egress-drivers.md
("Trust", "Corrections from step 7") and docs/plans/2026-12-07-component-
updates.md (decision 1).
"""
from __future__ import annotations

import contextlib
import fcntl
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
from pathlib import Path

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))
import egress_run as r  # noqa: E402

REPO = "bkaganovich-stack/shunt"


def _default_url() -> str:
    # A beta reads the manifest from the beta branch, where it is tested
    # before it reaches main with the release. The serial rule still holds:
    # main only ever receives what beta already had.
    branch = "beta" if "~" in shunt_version() else "main"
    return "https://raw.githubusercontent.com/%s/%s/components/manifest.json" % (REPO, branch)
ALLOWED = Path(os.environ.get("SHUNT_ALLOWED_SIGNERS", "/usr/share/shunt/allowed_signers"))
PRINCIPAL = "shunt-manifest"
NAMESPACE = "shunt-manifest"
# The accepted manifest and its signature, kept so the serial check survives a
# reboot and so a gateway that cannot reach GitHub still knows what it trusts.
ACCEPTED = r.CFG / "manifest.json"
ACCEPTED_SIG = r.CFG / "manifest.json.sig"
# The highest serial ever accepted and its digest, written before the pair
# above: if a write of the pair is cut short and the pair no longer verifies,
# this still refuses a replay of an older manifest.
HIGH = r.CFG / "manifest-serial.json"
# What this script installed: id -> version, sha256, serial, time.
RECORD = r.CFG / "drivers-signed.json"
# Held around every change to the accepted manifest, the drivers and the
# record, by the web interface and the command line alike.
LOCK = r.CFG / "driver-store.lock"

MAX_MANIFEST = 256 * 1024
MAX_ARCHIVE = 64 * 1024 * 1024
MAX_UNPACKED = 128 * 1024 * 1024
MAX_MEMBERS = 200
FILE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
SHA_RE = re.compile(r"^[0-9a-f]{64}$")
VER_RE = re.compile(r"^[0-9A-Za-z.+~-]{1,40}$")
EXEC = ("adapter", "client")     # the same rule as packaging/build.sh


class Refused(Exception):
    """Anything this script will not do, with the reason the user is shown."""


# ── versions ────────────────────────────────────────────────────────────────

def _ver_key(v: str) -> tuple:
    """
    Enough of Debian's ordering for Shunt's own versions: 2.34.0 > 2.34.0~beta9
    > 2.34.0~beta10 is wrong lexically, so the part after "~" sorts below the
    release and numbers inside it sort as numbers.
    """
    def parts(s):
        return tuple((0, int(p)) if p.isdigit() else (1, p) for p in re.findall(r"\d+|[A-Za-z]+", s))
    base, _, pre = v.partition("~")
    return (parts(base), (0, parts(pre)) if pre else (1, ()))


def newer_or_equal(have: str, need: str) -> bool:
    return _ver_key(have) >= _ver_key(need)


def shunt_version() -> str:
    """The installed Shunt's version, from the web app that carries it."""
    for p in (Path("/opt/shunt/web/main.py"), _HERE.parent / "web" / "main.py"):
        try:
            m = re.search(r'^VERSION *= *"([^"]+)"', p.read_text(), re.M)
        except OSError:
            continue
        if m:
            return m.group(1)
    return "0"


# ── the manifest ────────────────────────────────────────────────────────────

def check_shape(m) -> list[str]:
    """What is wrong with a manifest's structure; [] if nothing."""
    errs = []
    if not isinstance(m, dict):
        return ["manifest: not an object"]
    if not isinstance(m.get("serial"), int) or isinstance(m.get("serial"), bool) or m["serial"] < 1:
        errs.append("serial: a positive integer")
    if not isinstance(m.get("issued"), str):
        errs.append("issued: a time")
    comps = m.get("components", {})
    if not isinstance(comps, dict):
        errs.append("components: an object")
        comps = {}
    for name, c in comps.items():
        w = "components.%s" % name
        if not isinstance(c, dict):
            errs.append("%s: an object" % w)
            continue
        unknown = set(c) - {"version", "branch", "known", "amd64"}
        if unknown:
            errs.append("%s: unknown %s" % (w, ", ".join(sorted(unknown))))
        for k in ("version", "branch"):
            if not isinstance(c.get(k), str) or not VER_RE.match(c[k]):
                errs.append("%s.%s: a version" % (w, k))
        known = c.get("known", {})
        if not isinstance(known, dict) or not all(
                isinstance(h, str) and SHA_RE.match(h) and isinstance(v, str) and VER_RE.match(v)
                for h, v in known.items()):
            errs.append("%s.known: sha256 of a binary -> its version" % w)
        a = c.get("amd64")
        if a is not None and (not isinstance(a, dict) or set(a) - {"url", "sha256", "member"}
                              or not str(a.get("url", "")).startswith("https://")
                              or not SHA_RE.match(str(a.get("sha256", "")))):
            errs.append("%s.amd64: {url (https), sha256, member?}" % w)
    drv = m.get("drivers", {})
    if not isinstance(drv, dict):
        return errs + ["drivers: an object"]
    for ident, d in drv.items():
        w = "drivers.%s" % ident
        if not r.ID_RE.match(ident):
            errs.append("%s: not a driver id" % w)
            continue
        if not isinstance(d, dict):
            errs.append("%s: an object" % w)
            continue
        unknown = set(d) - {"version", "url", "sha256", "size", "requires", "label", "summary"}
        if unknown:
            errs.append("%s: unknown %s" % (w, ", ".join(sorted(unknown))))
        if not isinstance(d.get("version"), str) or not VER_RE.match(d["version"]):
            errs.append("%s.version: a version" % w)
        if not isinstance(d.get("url"), str) or not d["url"].startswith("https://"):
            errs.append("%s.url: an https URL" % w)
        if not isinstance(d.get("sha256"), str) or not SHA_RE.match(d["sha256"]):
            errs.append("%s.sha256: 64 lowercase hex digits" % w)
        if "size" in d and (not isinstance(d["size"], int) or not 0 < d["size"] <= MAX_ARCHIVE):
            errs.append("%s.size: bytes, at most %d" % (w, MAX_ARCHIVE))
        if "requires" in d and (not isinstance(d["requires"], str) or not VER_RE.match(d["requires"])):
            errs.append("%s.requires: a Shunt version" % w)
        for k in ("label", "summary"):
            if k in d and not isinstance(d[k], str):
                errs.append("%s.%s: text" % (w, k))
    return errs


def verify(data: bytes, sig: bytes, allowed: Path | None = None) -> dict:
    """
    The manifest, if the signature over these exact bytes is good and the
    structure is sound. ssh-keygen does the cryptography; nothing here parses
    a byte of the manifest before it has said yes.
    """
    allowed = allowed or ALLOWED
    try:
        keys = [l for l in allowed.read_text().splitlines() if l.strip() and not l.lstrip().startswith("#")]
    except OSError:
        keys = []
    if not keys:
        raise Refused("no signing key in %s: this build cannot check a manifest" % allowed)
    if len(data) > MAX_MANIFEST:
        raise Refused("manifest too large (%d bytes)" % len(data))
    with tempfile.TemporaryDirectory() as td:
        sp = Path(td) / "manifest.sig"
        sp.write_bytes(sig)
        try:
            p = subprocess.run(["ssh-keygen", "-Y", "verify", "-f", str(allowed), "-I", PRINCIPAL,
                                "-n", NAMESPACE, "-s", str(sp)],
                               input=data, capture_output=True, timeout=30)
        except (OSError, subprocess.SubprocessError) as e:
            raise Refused("cannot run ssh-keygen: %s" % e)
    if p.returncode != 0:
        raise Refused("manifest signature is not valid")
    try:
        m = json.loads(data)
    except ValueError as e:
        raise Refused("manifest is signed but not JSON: %s" % e)
    errs = check_shape(m)
    if errs:
        raise Refused("manifest is signed but malformed: %s" % "; ".join(errs))
    m.setdefault("drivers", {})
    m.setdefault("components", {})
    return m


def accepted() -> dict | None:
    """The last manifest this gateway accepted, re-verified; None if none."""
    try:
        return verify(ACCEPTED.read_bytes(), ACCEPTED_SIG.read_bytes())
    except (OSError, Refused):
        return None


@contextlib.contextmanager
def _locked():
    LOCK.parent.mkdir(parents=True, exist_ok=True)
    with open(LOCK, "a") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(f, fcntl.LOCK_UN)


def _write(path: Path, blob: bytes, mode: int = 0o644) -> None:
    """Replace a file so that after a crash it is either old or new, whole."""
    tmp = path.with_name(path.name + ".new")
    with open(tmp, "wb") as f:
        f.write(blob)
        f.flush()
        os.fsync(f.fileno())
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def high_water() -> tuple[int, str | None]:
    """The highest serial accepted and its sha256, from the mark or the pair."""
    best = (0, None)
    try:
        d = json.loads(HIGH.read_text())
        if isinstance(d.get("serial"), int):
            best = (d["serial"], d.get("sha256"))
    except (OSError, ValueError, AttributeError):
        pass
    old = accepted()
    if old is not None and old["serial"] > best[0]:
        best = (old["serial"], hashlib.sha256(ACCEPTED.read_bytes()).hexdigest())
    return best


def accept(data: bytes, sig: bytes) -> dict:
    """
    Verify a manifest and make it the accepted one. A lower serial than the
    highest ever accepted is a replay; the same serial must be the same bytes.
    """
    m = verify(data, sig)
    digest = hashlib.sha256(data).hexdigest()
    with _locked():
        serial, seen = high_water()
        if m["serial"] < serial:
            raise Refused("manifest serial %d is older than the accepted %d" % (m["serial"], serial))
        if m["serial"] == serial and seen is not None and digest != seen:
            raise Refused("manifest serial %d was already accepted with other contents" % m["serial"])
        ACCEPTED.parent.mkdir(parents=True, exist_ok=True)
        # The mark first: from here on nothing older is accepted, whatever
        # happens to the pair below.
        _write(HIGH, (json.dumps({"serial": m["serial"], "sha256": digest}) + "\n").encode())
        _write(ACCEPTED_SIG, sig)
        _write(ACCEPTED, data)
    return m


def _get(url: str, limit: int, timeout: float = 30) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "shunt-driver-store"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        if not resp.geturl().startswith("https://"):
            raise Refused("redirected away from https: %s" % resp.geturl())
        body = resp.read(limit + 1)
    if len(body) > limit:
        raise Refused("%s: larger than %d bytes" % (url, limit))
    return body


def manifest_url() -> str:
    return os.environ.get("SHUNT_MANIFEST_URL") or _default_url()


def fetch(url: str | None = None, get=_get) -> dict:
    """Fetch the manifest and its signature, verify, accept."""
    url = url or manifest_url()
    try:
        data = get(url, MAX_MANIFEST)
        sig = get(url + ".sig", 16 * 1024)
    except Refused:
        raise
    except Exception as e:
        raise Refused("cannot fetch the manifest: %s" % e)
    return accept(data, sig)


# ── what is installed ───────────────────────────────────────────────────────

def record() -> dict:
    try:
        d = json.loads(RECORD.read_text())
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def _save_record(d: dict) -> None:
    RECORD.parent.mkdir(parents=True, exist_ok=True)
    _write(RECORD, (json.dumps(d, indent=2, sort_keys=True) + "\n").encode())


def packaged(ident: str, root: Path | None = None) -> bool:
    """Whether dpkg owns this driver: then it is the package's to change."""
    root = root or r.DRIVERS
    try:
        p = subprocess.run(["dpkg-query", "-S", str(root / ident / "driver.json")],
                           capture_output=True, timeout=15)
    except (OSError, subprocess.SubprocessError):
        return False
    return p.returncode == 0


def origin(ident: str, root: Path | None = None, is_packaged=packaged) -> str | None:
    """'package', 'signed', 'local' (present, from neither) or None (absent)."""
    root = root or r.DRIVERS
    if not (root / ident / "driver.json").is_file():
        return None
    if is_packaged(ident, root):
        return "package"
    return "signed" if ident in record() else "local"


def offered(m: dict, root: Path | None = None, have: str | None = None, is_packaged=packaged) -> list[dict]:
    """Each driver the manifest names, with what installing it would do here."""
    have = have or shunt_version()
    rec = record()
    out = []
    for ident, d in sorted(m.get("drivers", {}).items()):
        o = origin(ident, root, is_packaged)
        cur = rec.get(ident, {}).get("version") if o == "signed" else None
        if o in ("package", "local"):
            state = o
        elif d.get("requires") and not newer_or_equal(have, d["requires"]):
            state = "needs-shunt"
        elif o is None:
            state = "available"
        elif cur == d["version"] and rec[ident].get("sha256") == d["sha256"]:
            state = "current"
        else:
            state = "update"
        out.append({"id": ident, "version": d["version"], "installed": cur, "state": state,
                    "label": d.get("label") or ident, "summary": d.get("summary", ""),
                    "requires": d.get("requires")})
    return out


# ── archives ────────────────────────────────────────────────────────────────

def unpack(blob: bytes, ident: str, dest: Path) -> None:
    """
    Unpack <id>/<file>... into dest/<id>/, refusing anything else: links,
    devices, subdirectories, absolute or dotted names, too many or too large.
    Nothing from the archive's own modes or owners is kept.
    """
    try:
        tf = tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz")
    except (tarfile.TarError, OSError, EOFError) as e:
        raise Refused("not a gzip tar archive: %s" % e)
    out = dest / ident
    out.mkdir(mode=0o755)
    total = n = 0
    with tf:
        for mem in tf:
            n += 1
            if n > MAX_MEMBERS:
                raise Refused("archive has more than %d members" % MAX_MEMBERS)
            name = mem.name.rstrip("/")
            if name in (ident, "./" + ident) and mem.isdir():
                continue
            head, _, base = name.removeprefix("./").partition("/")
            if head != ident or not FILE_RE.match(base) or "/" in base:
                raise Refused("archive member %r: only %s/<file> is allowed" % (mem.name, ident))
            if not mem.isreg():
                raise Refused("archive member %r: only regular files are allowed" % mem.name)
            total += mem.size
            if total > MAX_UNPACKED:
                raise Refused("archive unpacks to more than %d bytes" % MAX_UNPACKED)
            target = out / base
            if target.exists():
                raise Refused("archive member %r appears twice" % mem.name)
            src = tf.extractfile(mem)
            with open(target, "xb") as f:
                shutil.copyfileobj(src, f)
            os.chmod(target, 0o755 if base in EXEC else 0o644)
    if not (out / "driver.json").is_file():
        raise Refused("archive has no %s/driver.json" % ident)


# ── install and remove ──────────────────────────────────────────────────────

def _systemctl(*args) -> int:
    try:
        return subprocess.run(["systemctl", *args], capture_output=True, timeout=120).returncode
    except (OSError, subprocess.SubprocessError):
        return 1


def install(*a, **kw) -> dict:
    """Install or update a driver; see _install. One change at a time."""
    with _locked():
        return _install(*a, **kw)


def remove(*a, **kw) -> None:
    with _locked():
        _remove(*a, **kw)


def _install(ident: str, m: dict | None = None, root: Path | None = None, get=_get,
            have: str | None = None, is_packaged=packaged, restart=_systemctl) -> dict:
    """
    Install or update the driver the accepted manifest names. The new
    directory is built beside the old one and swapped in with renames, so a
    failure at any point leaves the installed driver as it was.
    """
    root = root or r.DRIVERS
    m = m if m is not None else accepted()
    if m is None:
        raise Refused("no verified manifest: fetch it first")
    if not r.ID_RE.match(ident or ""):
        raise Refused("not a driver id: %r" % ident)
    d = m["drivers"].get(ident)
    if d is None:
        raise Refused("the manifest (serial %d) does not name %s" % (m["serial"], ident))
    o = origin(ident, root, is_packaged)
    if o == "package":
        raise Refused("%s ships with Shunt; it is updated with Shunt" % ident)
    if o == "local":
        raise Refused("%s is installed but not from the manifest; it is left alone" % ident)
    have = have or shunt_version()
    if d.get("requires") and not newer_or_equal(have, d["requires"]):
        raise Refused("%s %s needs Shunt %s or later (this is %s)" % (ident, d["version"], d["requires"], have))
    try:
        blob = get(d["url"], d.get("size") or MAX_ARCHIVE, timeout=300)
    except Refused:
        raise
    except Exception as e:
        raise Refused("cannot download %s: %s" % (ident, e))
    if hashlib.sha256(blob).hexdigest() != d["sha256"]:
        raise Refused("%s: the download's sha256 is not the manifest's" % ident)
    root.mkdir(parents=True, exist_ok=True)
    stage = Path(tempfile.mkdtemp(prefix=".incoming-%s-" % ident, dir=root))
    try:
        os.chmod(stage, 0o755)
        unpack(blob, ident, stage)
        try:
            new = r.load(ident, stage)
        except r.Invalid as e:
            raise Refused("%s does not pass the runner's checks: %s" % (ident, e))
        live, old = root / ident, root / (".old-%s" % ident)
        if old.exists():
            shutil.rmtree(old)
        if live.exists():
            os.rename(live, old)
        os.rename(stage / ident, live)
        shutil.rmtree(old, ignore_errors=True)
    finally:
        shutil.rmtree(stage, ignore_errors=True)
    rec = record()
    rec[ident] = {"version": d["version"], "sha256": d["sha256"], "serial": m["serial"],
                  "installed": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    _save_record(rec)
    # A running driver picks up the new files; a stopped one stays stopped.
    # A port driver has no unit of its own: its carrier builds its inbound,
    # routes and firewall from it at start, so the carrier is what restarts.
    if o == "signed":
        unit = (new.get("port") or {}).get("host") if new["kind"] == "port" else ident
        if unit:
            restart("try-restart", "shunt-driver@%s.service" % unit)
    return {"id": ident, "version": d["version"], "label": new.get("label", ident),
            "updated": o == "signed"}


def _remove(ident: str, root: Path | None = None, is_packaged=packaged, active=None) -> None:
    root = root or r.DRIVERS
    if not r.ID_RE.match(ident or ""):
        raise Refused("not a driver id: %r" % ident)
    o = origin(ident, root, is_packaged)
    if o is None:
        raise Refused("%s is not installed" % ident)
    if o != "signed":
        raise Refused("%s was not installed from the manifest" % ident)
    active = active or (lambda i: _systemctl("is-active", "--quiet", "shunt-driver@%s.service" % i) == 0)
    if active(ident):
        raise Refused("%s is running: turn it off first" % ident)
    shutil.rmtree(root / ident)
    rec = record()
    rec.pop(ident, None)
    _save_record(rec)


# ── command line ────────────────────────────────────────────────────────────

def main(argv: list[str]) -> int:
    cmd = argv[1] if len(argv) > 1 else ""
    try:
        if cmd == "fetch" and len(argv) == 2:
            m = fetch()
            print("ok   serial %d, issued %s, %d driver(s)" % (m["serial"], m["issued"], len(m["drivers"])))
        elif cmd == "list" and len(argv) == 2:
            m = accepted()
            if m is None:
                raise Refused("no verified manifest: run fetch")
            print("serial %d, issued %s" % (m["serial"], m["issued"]))
            for row in offered(m):
                print("  %-14s %-10s %-12s %s" % (row["id"], row["version"], row["state"], row["label"]))
        elif cmd == "install" and len(argv) == 3:
            res = install(argv[2])
            print("%s %s %s" % ("updated" if res["updated"] else "installed", res["id"], res["version"]))
        elif cmd == "remove" and len(argv) == 3:
            remove(argv[2])
            print("removed %s" % argv[2])
        else:
            print(__doc__.strip().splitlines()[2], file=sys.stderr)
            return 2
    except Refused as e:
        print("refused: %s" % e, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
