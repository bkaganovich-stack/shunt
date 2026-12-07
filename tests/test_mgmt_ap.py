"""
Rescue Wi-Fi AP (src/scripts/mgmt_ap.sh): which interface it picks.
Run:  python -m pytest tests/test_mgmt_ap.py -v

The script runs against a fake /sys/class/net and udev database; nothing
touches a real radio. On 2026-11-27 the unit started while the Wi-Fi driver
was loading: once it found no card and went on with an empty name, once it
took "wlan0" a moment before udev renamed it "wlp2s0".
"""
import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "src/scripts/mgmt_ap.sh"

pytestmark = pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")


def card(sysnet: Path, name: str, index: int, driver: str = "iwlwifi") -> None:
    d = sysnet / name
    (d / "wireless").mkdir(parents=True)
    (d / "ifindex").write_text(f"{index}\n")
    drv = sysnet.parent / "drivers" / driver
    drv.mkdir(parents=True, exist_ok=True)
    (d / "device").mkdir()
    (d / "device" / "driver").symlink_to(drv)


def run(tmp_path: Path, action: str = "detect", wait: int = 1):
    env = {**os.environ, "SHUNT_SYSNET": str(tmp_path / "net"),
           "SHUNT_UDEVDB": str(tmp_path / "udev"), "SHUNT_WIFI_WAIT": str(wait),
           "PATH": "/usr/bin:/bin"}
    env.pop("AP_IF", None)
    return subprocess.run(["bash", str(SCRIPT), action], env=env,
                          capture_output=True, text=True, timeout=30)


@pytest.fixture
def tree(tmp_path):
    (tmp_path / "net").mkdir()
    (tmp_path / "udev").mkdir()
    return tmp_path


def test_settled_card_is_picked(tree):
    card(tree / "net", "wlp2s0", 3)
    (tree / "udev" / "n3").write_text("")
    r = run(tree)
    assert r.returncode == 0 and r.stdout.strip() == "wlp2s0"


def test_name_before_udev_rename_is_not_taken(tree):
    # The kernel's wlan0, which udev has not processed yet: taking it is what
    # left hostapd asking for a device that was gone a moment later.
    card(tree / "net", "wlan0", 3)
    r = run(tree)
    assert r.returncode != 0 and "wlan0" not in r.stdout


def test_no_card_fails_with_a_reason_not_an_empty_name(tree):
    (tree / "net" / "lo").mkdir()
    r = run(tree)
    assert r.returncode != 0
    assert r.stdout.strip() == ""


def test_dongle_preferred_over_intel(tree):
    card(tree / "net", "wlp2s0", 3, "iwlwifi")
    card(tree / "net", "wlx001122", 7, "ath9k_htc")
    (tree / "udev" / "n3").write_text("")
    (tree / "udev" / "n7").write_text("")
    assert run(tree).stdout.strip() == "wlx001122"


def test_up_without_a_card_names_the_problem(tree, tmp_path):
    conf = tmp_path / "hostapd.conf"
    conf.write_text("interface=wlan0\n")
    text = SCRIPT.read_text().replace("/opt/shunt/config/mgmt-ap-hostapd.conf", str(conf))
    patched = tmp_path / "mgmt_ap.sh"
    patched.write_text(text)
    env = {**os.environ, "SHUNT_SYSNET": str(tree / "net"), "SHUNT_UDEVDB": str(tree / "udev"),
           "SHUNT_WIFI_WAIT": "1", "PATH": "/usr/bin:/bin"}
    env.pop("AP_IF", None)
    r = subprocess.run(["bash", str(patched), "up"], env=env, capture_output=True, text=True, timeout=30)
    assert r.returncode == 1
    assert "Wi-Fi-адаптер не появился" in r.stderr
    assert conf.read_text() == "interface=wlan0\n"   # nothing was rewritten


def test_unit_has_time_to_wait():
    unit = (ROOT / "systemd/shunt-mgmt-ap.service").read_text()
    assert "TimeoutStartSec" not in unit or "infinity" in unit or \
        int(unit.split("TimeoutStartSec=")[1].split()[0].rstrip("s")) >= 60
