"""shunt-egress-bin's postinst restarts only the drivers whose client changed."""
import os
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
POSTINST = ROOT / "packaging" / "egress-bin.postinst"

FAKE_SYSTEMCTL = """#!/bin/sh
echo "$*" >> "$CALLS"
case "$1" in
  list-units) cat "$UNITS" ;;
  show) u=$(echo "$*" | awk '{print $NF}'); echo "/system.slice/$u" ;;
  restart) [ -z "$FAIL" ] || exit 1 ;;
esac
"""


@pytest.fixture
def gw(tmp_path):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    fake = tmp_path / "fake"
    fake.mkdir()
    (fake / "systemctl").write_text(FAKE_SYSTEMCTL)
    (fake / "systemctl").chmod(0o755)
    run = tmp_path / "run"
    run.mkdir()
    units = tmp_path / "units"
    units.write_text("")
    calls = tmp_path / "calls"
    calls.write_text("")
    state = {"pid": 100}

    def unit(ident, binary, old, new):
        """An active driver whose client unit runs <binary>: old content
        running, new content installed now."""
        name = f"shunt-driver-client@{ident}.service"
        (bindir / binary).write_text(new)
        # What a replaced binary looks like through /proc/<pid>/exe.
        gone = bindir / (binary + " (deleted)")
        gone.write_text(old)
        state["pid"] += 1
        pid = str(state["pid"])
        proc = tmp_path / "proc" / pid
        proc.mkdir(parents=True)
        (proc / "exe").symlink_to(gone)
        cg = tmp_path / "cg" / "system.slice" / name
        cg.mkdir(parents=True)
        (cg / "cgroup.procs").write_text(pid + "\n")
        with units.open("a") as f:
            f.write(f"{name} loaded active running Shunt client\n")

    def postinst(*args, fail=False):
        env = dict(os.environ,
                   PATH=f"{fake}:{os.environ['PATH']}",
                   CALLS=str(calls), UNITS=str(units),
                   FAIL="1" if fail else "",
                   SHUNT_EGRESS_BIN=str(bindir),
                   SHUNT_CGROUP_ROOT=str(tmp_path / "cg"),
                   SHUNT_PROC=str(tmp_path / "proc"),
                   SHUNT_SYSTEMD_RUN=str(run))
        r = subprocess.run(["sh", str(POSTINST), *args], env=env,
                           capture_output=True, text=True)
        restarted = [l.split()[1] for l in calls.read_text().splitlines()
                     if l.startswith("restart ")]
        return r, restarted

    return unit, postinst


def test_an_upgrade_restarts_the_driver_whose_client_changed(gw):
    unit, postinst = gw
    unit("trusttunnel", "trusttunnel_client", "1.1.12", "1.3.0")
    r, restarted = postinst("configure", "1.1.12+awg3.1.20260812")
    assert r.returncode == 0
    assert restarted == ["shunt-driver@trusttunnel.service"]


def test_a_driver_whose_client_is_unchanged_keeps_running(gw):
    unit, postinst = gw
    unit("amnezia", "amneziawg-go", "awg", "awg")
    unit("trusttunnel", "trusttunnel_client", "1.1.12", "1.3.0")
    _, restarted = postinst("configure", "1.1.12+awg3.1.20260812")
    assert restarted == ["shunt-driver@trusttunnel.service"]


def test_a_driver_running_something_else_is_left_alone(gw, tmp_path):
    unit, postinst = gw
    unit("fptn", "fptn-client", "a", "b")
    # fptn's client is not this package's: move it out of the bin dir.
    exe = tmp_path / "proc" / "101" / "exe"
    elsewhere = tmp_path / "usr-bin-fptn-client"
    elsewhere.write_text("a")
    exe.unlink()
    exe.symlink_to(elsewhere)
    _, restarted = postinst("configure", "1.1.12+awg3.1.20260812")
    assert restarted == []


def test_a_first_install_restarts_nothing(gw):
    unit, postinst = gw
    unit("trusttunnel", "trusttunnel_client", "1.1.12", "1.3.0")
    _, restarted = postinst("configure", "")
    assert restarted == []


def test_a_driver_that_fails_to_restart_does_not_fail_the_install(gw):
    unit, postinst = gw
    unit("trusttunnel", "trusttunnel_client", "1.1.12", "1.3.0")
    r, restarted = postinst("configure", "1.1.12+awg3.1.20260812", fail=True)
    assert r.returncode == 0
    assert restarted == ["shunt-driver@trusttunnel.service"]
    assert "did not restart" in r.stderr


def test_the_package_ships_the_postinst():
    text = (ROOT / "packaging" / "build-egress.sh").read_text()
    assert 'packaging/egress-bin.postinst" "$C/DEBIAN/postinst"' in text
