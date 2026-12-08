"""
Resolvers for direct names get a direct route (2026-12-08: the provider's
resolvers stopped answering, and a fallback added in settings went into the
tunnel because only the DHCP lease's resolvers had one).
"""
import json
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src" / "web"))
import main as m  # noqa: E402


def direct_dns(tmp_path, lease, settings):
    text = (ROOT / "src" / "scripts" / "iptables.sh").read_text()
    fn = text[text.index("direct_dns() {"):text.index("\n}\n", text.index("direct_dns() {")) + 3]
    (tmp_path / "leases").mkdir()
    (tmp_path / "leases" / "1").write_text(lease)
    (tmp_path / "settings.json").write_text(json.dumps(settings))
    fn = fn.replace("/run/systemd/netif/leases/*", str(tmp_path / "leases") + "/*") \
           .replace("/opt/shunt/config/settings.json", str(tmp_path / "settings.json"))
    return subprocess.run(["bash", "-c", fn + "\ndirect_dns"], capture_output=True, text=True).stdout.split()


def test_lease_and_settings_resolvers_both_go_direct(tmp_path):
    got = direct_dns(tmp_path, "DNS=213.234.193.1 85.21.2.1\n",
                     {"dns": {"upstream_ru": ["213.234.193.1", "77.88.8.8", "not-an-ip", "77.88.8.1#5353"]}})
    assert got == ["213.234.193.1", "77.88.8.1", "77.88.8.8", "85.21.2.1"]


def test_no_settings_file_still_gives_the_lease(tmp_path):
    got = direct_dns(tmp_path, "DNS=213.234.193.1\n", {})
    assert got == ["213.234.193.1"]


def test_saving_dns_settings_adds_the_missing_rules(monkeypatch):
    runs = []

    def run(argv, **k):
        runs.append(argv)
        out = "50:\tfrom all to 213.234.193.1 lookup main\n" if argv[:2] == ["ip", "rule"] and "show" in argv else ""
        return SimpleNamespace(stdout=out, returncode=0)
    monkeypatch.setattr(m.subprocess, "run", run)
    m._direct_dns_rules({"upstream_ru": ["213.234.193.1", "77.88.8.8", "bad", "77.88.8.1#5353"]})
    adds = [a for a in runs if "add" in a]
    assert adds == [["ip", "rule", "add", "to", "77.88.8.8/32", "priority", "50", "lookup", "main"],
                    ["ip", "rule", "add", "to", "77.88.8.1/32", "priority", "50", "lookup", "main"]]
