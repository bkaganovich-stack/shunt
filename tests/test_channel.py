"""tools/channel.sh: a switched-off egress is reported as off, not down."""
import json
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
