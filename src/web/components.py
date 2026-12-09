"""
Component version check (component-updates plan, stage 1).

For each third-party part of the gateway: the version installed, the version
the signed component manifest vets, and the newest upstream release. Nothing
here installs anything; stage 2 will.

The vetted version is read only from a manifest whose signature has been
verified (driver_store.fetch, or the accepted copy when GitHub cannot be
reached), because the page shows it as safe to install.
"""
from __future__ import annotations

import hashlib
import json
import re
import subprocess
import urllib.request
from concurrent.futures import ThreadPoolExecutor

EBIN = "/opt/shunt/egress/bin"

# name -> how to read it here and where its releases are. "upstream" is
# "release" (latest non-prerelease release) or "tag" (newest tag: amneziawg-go
# and amneziawg-tools publish no releases). check_only: updated by its own
# channel, never by Shunt (plan, decision 6).
COMPONENTS = {
    "xray": {"label": "Xray", "cmd": ["/opt/shunt/bin/xray", "version"],
             "pattern": r"^Xray (\S+)", "repo": "XTLS/Xray-core", "upstream": "release"},
    "sing-box": {"label": "sing-box", "cmd": ["/usr/bin/sing-box", "version"],
                 "pattern": r"^sing-box version (\S+)", "repo": "SagerNet/sing-box", "upstream": "release"},
    "trusttunnel": {"label": "TrustTunnel client", "cmd": [EBIN + "/trusttunnel_client", "--version"],
                    "pattern": r"^trusttunnel_client (\S+)", "repo": "TrustTunnel/TrustTunnelClient",
                    "upstream": "release"},
    # Its --version is a constant upstream never bumps (0.0.20250522 on every
    # tag), so the binary is known by its sha256 from the manifest instead.
    "amneziawg-go": {"label": "amneziawg-go", "path": EBIN + "/amneziawg-go",
                     "repo": "amnezia-vpn/amneziawg-go", "upstream": "tag"},
    "awg": {"label": "amneziawg-tools (awg)", "cmd": [EBIN + "/awg", "--version"],
            "pattern": r"^amneziawg-tools v?(\S+)", "repo": "amnezia-vpn/amneziawg-tools", "upstream": "tag"},
    "adguardvpn-cli": {"label": "AdGuard VPN CLI", "cmd": ["/usr/local/bin/adguardvpn-cli", "--version"],
                       "pattern": r"AdGuard VPN CLI v?(\S+)", "repo": "AdguardTeam/AdGuardVPNCLI",
                       "upstream": "release", "check_only": True},
    "fptn": {"label": "FPTN client", "package": "fptn-client-cli",
             "repo": "fptn-project/fptn", "upstream": "release", "check_only": True},
}

STATES = ("current", "update", "unvetted", "new-branch", "unknown", "absent")


# ── versions ────────────────────────────────────────────────────────────────

def parse(v) -> tuple[int, ...] | None:
    """
    A version as numbers: "v1.14.8" -> (1, 14, 8), "3.1.20261116" -> (3, 1,
    20261116). A pre-release ("1.15.0-beta.1", "1.3.0-rc1") is not a version
    this check offers, so it does not parse.
    """
    if not isinstance(v, str):
        return None
    m = re.fullmatch(r"v?(\d+(?:\.\d+)*)", v.strip())
    return tuple(int(p) for p in m.group(1).split(".")) if m else None


def in_branch(v: tuple, branch: str | None) -> bool:
    """Whether a version is in a branch: (1, 14, 8) is in "1.14", not in "1.15"."""
    b = parse(branch) if branch else None
    return b is not None and v[:len(b)] == b


def state(installed: tuple | None, vetted: dict | None, upstream: tuple | None,
          present: bool = True) -> str:
    """
    One of STATES. Never "update" towards a version that is not newer, and
    never "current" when nothing is known to compare with.
    """
    if not present:
        return "absent"
    if installed is None:
        return "unknown"
    vv = parse((vetted or {}).get("version"))
    branch = (vetted or {}).get("branch")
    if vv is not None and vv > installed:
        return "update"
    newest_known = max(installed, vv) if vv is not None else installed
    if upstream is not None and upstream > newest_known:
        if branch and not in_branch(upstream, branch):
            return "new-branch"
        return "unvetted"
    if upstream is None and vv is None:
        return "unknown"
    return "current"


# ── what is installed ───────────────────────────────────────────────────────

def _run(argv: list[str]) -> str | None:
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return None
    return (p.stdout or "") + (p.stderr or "") if p.returncode == 0 else None


def installed(name: str, spec: dict, vetted: dict | None, run=_run, read=None) -> tuple[bool, str | None]:
    """(present, version text or None)."""
    if "package" in spec:
        out = run(["dpkg-query", "-W", "-f=${Status} ${Version}", spec["package"]])
        if not out or not out.startswith("install ok installed"):
            return False, None
        return True, out.split()[-1]
    if "path" in spec:
        read = read or (lambda p: open(p, "rb").read())
        try:
            digest = hashlib.sha256(read(spec["path"])).hexdigest()
        except OSError:
            return False, None
        return True, ((vetted or {}).get("known") or {}).get(digest)
    out = run(spec["cmd"])
    if out is None:
        return False, None
    m = re.search(spec["pattern"], out, re.M)
    return True, (m.group(1) if m else None)


# ── upstream ────────────────────────────────────────────────────────────────

def _api(path: str, timeout: float = 15):
    req = urllib.request.Request("https://api.github.com/repos/" + path,
                                 headers={"User-Agent": "shunt-components",
                                          "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())


def upstream(spec: dict, api=_api) -> tuple[str, str]:
    """(version, release notes URL) of the newest upstream version."""
    repo = spec["repo"]
    if spec["upstream"] == "tag":
        best = None
        for t in api(repo + "/tags?per_page=30"):
            v = parse(t.get("name"))
            if v is not None and (best is None or v > best[0]):
                best = (v, t["name"])
        if best is None:
            raise ValueError("no version tags")
        return best[1].lstrip("v"), "https://github.com/%s/releases/tag/%s" % (repo, best[1])
    d = api(repo + "/releases/latest")
    return str(d.get("tag_name", "")).lstrip("v"), d.get("html_url") or ""


# ── the check ───────────────────────────────────────────────────────────────

def check(manifest: dict | None, run=_run, read=None, api=_api) -> list[dict]:
    """
    One row per component. Every failure stays in its own row: one
    unreachable repository or missing binary does not blank the table.
    """
    vetted_all = (manifest or {}).get("components") or {}

    def row(item):
        name, spec = item
        vetted = vetted_all.get(name)
        r = {"name": name, "label": spec["label"], "repo": spec["repo"],
             "check_only": bool(spec.get("check_only")),
             "installed": None, "vetted": (vetted or {}).get("version"),
             "branch": (vetted or {}).get("branch"), "upstream": None, "notes": None, "error": None}
        try:
            present, ver = installed(name, spec, vetted, run, read)
        except Exception as e:        # one component's failure is its own row's
            present, ver = True, None
            r["error"] = "installed version: %s" % e
        r["installed"] = ver
        try:
            r["upstream"], r["notes"] = upstream(spec, api)
        except Exception as e:
            r["error"] = (r["error"] + "; " if r["error"] else "") + "upstream: %s" % e
        r["state"] = state(parse(ver), vetted, parse(r["upstream"]), present)
        return r

    with ThreadPoolExecutor(max_workers=len(COMPONENTS)) as ex:
        return list(ex.map(row, COMPONENTS.items()))


def check_components() -> dict:
    """The check with the verified manifest: fetched, else the accepted copy."""
    import egresses
    egresses._runner()
    import driver_store as ds
    error = None
    try:
        m = ds.fetch()
    except ds.Refused as e:
        error = str(e)
        m = ds.accepted()
    return {"serial": (m or {}).get("serial"), "manifest_error": error, "components": check(m)}
