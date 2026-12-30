"""tools/channel.sh: a switched-off egress is reported as off, not down."""
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CH = (ROOT / "tools" / "channel.sh").read_text()


def switched_off_script(web: Path, settings: Path) -> str:
    body = re.search(r"<<'PY' \|\| true\n(.*?)\nPY\n", CH, re.S).group(1)
    return (body.replace("/opt/shunt/web", str(web))
                .replace("/opt/shunt/config/settings.json", str(settings)))


def test_the_installed_rule_names_the_switched_off_egresses(tmp_path):
    settings = tmp_path / "settings.json"
    settings.write_text(json.dumps({
        "adguard": {"enabled": True},
        "fptn": {"enabled": False, "socks_port": 1082},
    }))
    r = subprocess.run([sys.executable, "-c",
                        switched_off_script(ROOT / "src" / "web", settings)],
                       capture_output=True, text=True, cwd=tmp_path)
    assert r.returncode == 0, r.stderr
    off = r.stdout.split()
    assert "fptn" in off and "adguard" not in off


def test_probe_skips_a_switched_off_egress():
    probe = CH[CH.index("probe() {"):CH.index("kept() {")]
    assert 'off=" $(switched_off) "' in probe
    assert 'echo "$n=off"; continue' in probe


def test_an_unreadable_rule_probes_everything():
    # switched_off never fails the probe: on error it prints nothing.
    assert "python3 - 2>/dev/null <<'PY' || true" in CH


def test_rollback_counts_only_egresses_that_answered():
    # "off" before the install is not an egress that can be lost.
    assert '[ "${l#*=}" = ok ] || continue' in CH


# Going back to the release, with every command that would touch a system faked.

DRIVER_UNIT = "/lib/systemd/system/shunt-driver@.service"
COMMON = ["/opt/shunt/drivers/amnezia", "/opt/shunt/drivers/amnezia/driver.json",
          "/opt/shunt/drivers/trusttunnel", "/lib/systemd/system/shunt.service"]
BETA = COMMON + [DRIVER_UNIT, "/opt/shunt/drivers/newone", "/opt/shunt/drivers/newone/driver.json",
                 "/lib/systemd/system/shunt-newone.timer"]


def go_back(tmp_path, release_files, readable=True):
    keep = tmp_path / "keep"
    keep.mkdir()
    (keep / "shunt_9.9_all.deb").write_text("")
    log = tmp_path / "log"
    log.write_text("")
    fake = tmp_path / "bin"
    fake.mkdir()
    listing = "".join("-rw-r--r-- root/root 1 2026-01-01 00:00 .%s\n" % f for f in release_files)
    (tmp_path / "deb.txt").write_text(listing if readable else "")
    (tmp_path / "installed.txt").write_text("\n".join(BETA) + "\n")
    units = "shunt-driver@amnezia.service enabled\nshunt-driver@fromstore.service enabled\nshunt-driver@newone.service enabled"
    for name, body in {
        "dpkg-deb": "cat %s/deb.txt; exit %d" % (tmp_path, 0 if readable else 2),
        "dpkg": "cat %s/installed.txt" % tmp_path,
        "dpkg-query": "echo 9.9",
        "apt-get": 'echo "apt-get $*" >> %s' % log,
        "rm": 'echo "rm $*" >> %s' % log,
        "systemctl": 'case "$1" in list-unit*) echo "%s";; is-*) ;; *) echo "systemctl $*" >> %s;; esac' % (units, log),
    }.items():
        p = fake / name
        p.write_text("#!/bin/bash\n%s\n" % body)
        p.chmod(0o755)
    funcs = CH[CH.index("kept() {"):CH.index('case "$ACTION" in')]
    r = subprocess.run(["bash", "-c", "set -uo pipefail\nKEEP=%s\n%s\nto_release" % (keep, funcs)],
                       capture_output=True, text=True, env=dict(os.environ, PATH="%s:%s" % (fake, os.environ["PATH"])))
    return r, log.read_text()


def test_a_release_with_drivers_keeps_its_tunnels_running(tmp_path):
    r, log = go_back(tmp_path, COMMON + [DRIVER_UNIT])
    assert r.returncode == 0, r.stderr
    assert "apt-get" in log
    for running in ("amnezia", "trusttunnel", "fromstore", "shunt.service"):
        assert running not in log
    # Only the beta has these: stopped before its files go.
    before = log[:log.index("apt-get")]
    assert "disable --now shunt-driver@newone.service" in before
    assert "disable --now shunt-newone.timer" in before


def test_usr_lib_and_lib_are_the_same_place(tmp_path):
    r, log = go_back(tmp_path, [f.replace("/lib/", "/usr/lib/", 1) for f in COMMON + [DRIVER_UNIT]])
    assert r.returncode == 0, r.stderr
    assert "amnezia" not in log and "shunt.service" not in log


def test_a_release_from_before_drivers_still_stops_them(tmp_path):
    r, log = go_back(tmp_path, ["/lib/systemd/system/shunt.service"])
    assert r.returncode == 0, r.stderr
    assert log.index("disable --now shunt-driver@amnezia.service") < log.index("apt-get")


def test_an_unreadable_release_package_changes_nothing(tmp_path):
    r, log = go_back(tmp_path, COMMON, readable=False)
    assert r.returncode == 1
    assert log == ""
