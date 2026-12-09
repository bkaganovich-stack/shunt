"""
Step 6 of the egress-drivers plan: OpenVPN, added as drivers/openvpn and
nothing else -- the proof that a new way out needs no change to Shunt.
"""
import importlib.machinery
import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src" / "scripts"))
sys.path.insert(0, str(ROOT / "src" / "web"))
sys.path.insert(0, str(ROOT / "tests"))
import egress_run as er  # noqa: E402
from test_egress_run import FakeSystem, env  # noqa: E402,F401

DRIVER = ROOT / "drivers" / "openvpn"


def _adapter():
    loader = importlib.machinery.SourceFileLoader("ovpn_adapter", str(DRIVER / "adapter"))
    spec = importlib.util.spec_from_loader("ovpn_adapter", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


A = _adapter()
HOSTS = {"vpn.example.net": "198.51.100.7", "backup.example.net": "198.51.100.8"}


def resolve(host):
    if host[0].isdigit():
        return host
    if host not in HOSTS:
        raise ValueError("cannot resolve %s over DoH" % host)
    return HOSTS[host]


PROVIDER = """\
client
dev tun
proto udp
remote vpn.example.net 1194
remote 203.0.113.5 443 tcp
resolv-retry infinite
nobind
persist-key
persist-tun
auth-user-pass
script-security 2
up /etc/openvpn/update-resolv-conf
down /etc/openvpn/update-resolv-conf
redirect-gateway def1
dhcp-option DNS 10.8.0.1
plugin /usr/lib/openvpn/plugin.so
log /var/log/openvpn.log
user nobody
remote-cert-tls server
cipher AES-256-GCM
verb 4
<ca>
-----BEGIN CERTIFICATE-----
up /not/a/directive/inside/a/block
-----END CERTIFICATE-----
</ca>
key-direction 1
<tls-auth>
-----BEGIN OpenVPN Static key V1-----
abcdef
-----END OpenVPN Static key V1-----
</tls-auth>
"""


class TestManifest:
    def test_it_is_a_sound_driver(self):
        m = er.load("openvpn", ROOT / "drivers")
        assert m["kind"] == "tun" and m["routing"] == "runner" and m["endpoints"] == "adapter"
        assert m["client"]["capabilities"] == ["CAP_NET_ADMIN"] and not m["client"].get("root")
        assert m["adapter"]["in_namespace"] and not m["adapter"].get("capabilities")

    def test_the_client_cannot_be_told_otherwise_by_the_file(self):
        argv = er.load("openvpn", ROOT / "drivers")["client"]["exec"]
        for a, b in (("--dev", "ovpn0"), ("--dev-type", "tun"), ("--script-security", "1")):
            assert argv[argv.index(a) + 1] == b
        assert "--route-noexec" in argv
        # 2.6's --disable-dco is in the file, behind ignore-unknown-option, so
        # OpenVPN 2.5 (Ubuntu 22.04) still starts.
        assert not any("dco" in a for a in argv)
        # The command line comes after --config, so it wins over the file.
        assert argv.index("--config") < argv.index("--script-security")

    def test_it_appears_on_the_page_switched_off_with_its_forms(self):
        import egresses as eg
        eg._CACHE.clear()
        assert eg.CATALOG["openvpn"]["unit"] == "shunt-driver@openvpn.service"
        assert eg.order({})[-1] == "openvpn" and not eg.enabled({}, "openvpn", is_configured=lambda e: True)
        m = eg.drivers()["openvpn"]
        assert [i["key"] for i in m["inputs"] if eg.stored(i)] == ["ovpn", "user", "pass"]
        assert [i["key"] for i in eg.plain_inputs(m)] == ["mtu"]

    def test_it_is_configured_by_its_file_alone(self, tmp_path):
        import egresses as eg
        assert not eg.configured("openvpn", base=tmp_path)
        (tmp_path / "openvpn").mkdir()
        (tmp_path / "openvpn" / "ovpn").write_text("client\n")
        assert eg.configured("openvpn", base=tmp_path)

    def test_it_is_shipped_with_an_executable_adapter(self):
        build = (ROOT / "packaging" / "build.sh").read_text()
        assert 'for d in "$ROOT"/drivers/*/' in build and "adapter|client) install -m 755" in build
        assert (DRIVER / "adapter").stat().st_mode & 0o111
        assert (DRIVER / "README.md").is_file()


class TestAdapt:
    def test_remotes_are_pinned_and_named_as_endpoints(self):
        conf, eps = A.adapt(PROVIDER, resolve, "/run/shunt-driver/openvpn/auth")
        assert eps == ["198.51.100.7", "203.0.113.5"]
        assert "remote 198.51.100.7 1194\n" in conf and "remote 203.0.113.5 443 tcp\n" in conf
        assert "vpn.example.net" not in conf

    def test_what_the_runner_owns_is_dropped(self):
        conf, _ = A.adapt(PROVIDER, resolve, "/x/auth")
        lines = conf.splitlines()
        for gone in ("dev tun", "script-security 2", "redirect-gateway def1", "dhcp-option DNS 10.8.0.1",
                     "plugin /usr/lib/openvpn/plugin.so", "log /var/log/openvpn.log", "user nobody",
                     "verb 4", "up /etc/openvpn/update-resolv-conf", "down /etc/openvpn/update-resolv-conf"):
            assert gone not in lines, gone
        for kept in ("client", "nobind", "persist-tun", "remote-cert-tls server", "cipher AES-256-GCM",
                     "key-direction 1"):
            assert kept in lines, kept

    def test_inline_blocks_are_kept_verbatim(self):
        conf, _ = A.adapt(PROVIDER, resolve, "/x/auth")
        assert "<ca>\n-----BEGIN CERTIFICATE-----\nup /not/a/directive/inside/a/block\n" in conf
        assert "<tls-auth>\n-----BEGIN OpenVPN Static key V1-----\nabcdef\n" in conf

    def test_the_login_goes_to_its_file(self):
        conf, _ = A.adapt(PROVIDER, resolve, "/run/shunt-driver/openvpn/auth")
        assert conf.splitlines().count("auth-user-pass /run/shunt-driver/openvpn/auth") == 1
        assert "auth-user-pass\n" not in conf

    def test_a_login_on_the_page_replaces_one_in_the_file(self):
        text = "remote 203.0.113.5 1194\n<auth-user-pass>\nold\nsecret\n</auth-user-pass>\n"
        conf, _ = A.adapt(text, resolve, "/x/auth")
        assert "old" not in conf and "<auth-user-pass>" not in conf and "auth-user-pass /x/auth" in conf
        conf, _ = A.adapt(text, resolve, None)               # none given: the file's own is used
        assert "<auth-user-pass>\nold\nsecret\n</auth-user-pass>" in conf

    def test_connection_blocks_are_pinned_too(self):
        text = "client\n<connection>\nremote backup.example.net 1194 udp6\n</connection>\n"
        conf, eps = A.adapt(text, resolve, None)
        assert eps == ["198.51.100.8"] and "remote 198.51.100.8 1194 udp4" in conf
        assert "<connection>" in conf and "</connection>" in conf

    def test_ipv6_transport_becomes_ipv4(self):
        conf, _ = A.adapt("proto udp6\nremote 203.0.113.5\n", resolve, None)
        assert "proto udp4" in conf.splitlines()

    @pytest.mark.parametrize("text,why", [
        ("dev tap\nremote 203.0.113.5\n", "TAP"),
        ("dev-type tap\nremote 203.0.113.5\n", "TAP"),
        ("remote 203.0.113.5\nca /etc/openvpn/ca.crt\n", "встройте"),
        ("remote 203.0.113.5\ntls-crypt ta.key\n", "встройте"),
        ("remote 203.0.113.5\nconfig other.ovpn\n", "config"),
        ("client\nnobind\n", "remote"),
        ("remote nowhere.invalid 1194\n", "nowhere.invalid"),
        ("remote 203.0.113.5 1194 sctp\n", "sctp"),
        ("remote 203.0.113.5\nauth-user-pass\n", "логин"),
        ("remote 203.0.113.5\n<ca>\nunterminated\n", "<ca>"),
    ])
    def test_what_cannot_work_is_refused_in_words(self, text, why):
        with pytest.raises(A.Refused, match=why):
            A.adapt(text, resolve, None)


class TestOpenVpnParsing:
    @pytest.mark.parametrize("line,words", [
        ("remote 203.0.113.5 1194 # primary", ["remote", "203.0.113.5", "1194"]),
        ("remote 203.0.113.5 1194 ;primary", ["remote", "203.0.113.5", "1194"]),
        ('remote "vpn.example.net" 1194', ["remote", "vpn.example.net", "1194"]),
        ("remote 'vpn.example.net' '1194' udp", ["remote", "vpn.example.net", "1194", "udp"]),
        (r'setenv NAME "a \"quoted\" b"', ["setenv", "NAME", 'a "quoted" b']),
        ("tls-cipher a#b", ["tls-cipher", "a#b"]),       # # inside a word is not a comment
        ("# all comment", []),
    ])
    def test_words_as_openvpn_reads_them(self, line, words):
        assert A.tokens(line) == words

    def test_comments_and_quotes_on_a_remote_line_are_accepted(self):
        conf, eps = A.adapt('remote "vpn.example.net" 1194 udp # primary\nremote 203.0.113.5 443 ; backup\n',
                            resolve, None)
        assert eps == ["198.51.100.7", "203.0.113.5"]
        assert "remote 198.51.100.7 1194 udp" in conf.splitlines()
        assert "remote 203.0.113.5 443" in conf.splitlines()

    def test_an_unclosed_quote_is_refused(self):
        with pytest.raises(A.Refused, match="кавычка"):
            A.adapt('remote "203.0.113.5 1194\n', resolve, None)

    def test_the_tunnel_outlives_a_reconnect_and_dco_stays_off(self):
        conf, _ = A.adapt("remote 203.0.113.5\npersist-tun\ndisable-dco\n", resolve, None)
        lines = conf.splitlines()
        assert lines.count("persist-tun") == 1 and lines.count("disable-dco") == 1
        assert lines.index("ignore-unknown-option disable-dco") < lines.index("disable-dco")


class TestAdapterProcess:
    def run(self, tmp_path, ovpn, user=None, password=None, inputs=None):
        cred = tmp_path / "cred"
        cred.mkdir()
        (cred / "ovpn").write_text(ovpn)
        if user is not None:
            (cred / "user").write_text(user + "\n")
        if password is not None:
            (cred / "pass").write_text(password + "\n")
        run = tmp_path / "run"
        run.mkdir()
        adapter = tmp_path / "adapter"
        adapter.write_text((DRIVER / "adapter").read_text().replace(
            '"/opt/shunt/scripts"', repr(str(ROOT / "src" / "scripts"))))
        p = subprocess.run([sys.executable, "-I", str(adapter), str(cred), str(run)],
                           input=json.dumps(inputs or {}), capture_output=True, text=True, timeout=30)
        return p, run

    def test_writes_the_config_and_the_login_private(self, tmp_path):
        p, run = self.run(tmp_path, "client\nremote 203.0.113.5 1194\nauth-user-pass\n",
                          user="boris", password="s3cret", inputs={"mtu": 1400})
        assert p.returncode == 0, p.stderr
        assert er.parse_facts(p.stdout) == {"ENDPOINTS": "203.0.113.5", "MTU": "1400"}
        conf = (run / "client.ovpn").read_text()
        assert "auth-user-pass %s" % (run / "auth") in conf and "s3cret" not in conf
        assert (run / "auth").read_text() == "boris\ns3cret\n"
        for f in ("client.ovpn", "auth"):
            assert oct((run / f).stat().st_mode & 0o777) == "0o600"

    def test_a_login_without_a_password_is_refused(self, tmp_path):
        p, run = self.run(tmp_path, "remote 203.0.113.5\n", user="boris")
        assert p.returncode == 1 and "логин, и пароль" in p.stderr and "Traceback" not in p.stderr
        assert not (run / "client.ovpn").exists()

    def test_a_refusal_is_one_line_and_exit_1(self, tmp_path):
        p, run = self.run(tmp_path, "dev tap\nremote 203.0.113.5\n")
        assert p.returncode == 1 and p.stderr.strip().count("\n") == 0 and "TAP" in p.stderr
        assert not (run / "client.ovpn").exists()


class TestRunner:
    """What egress_run makes of the shipped driver: the same as for any other."""

    def egress(self, env):
        import shutil
        shutil.copytree(DRIVER, env / "drivers" / "openvpn")
        cfg = env / "config" / "egress" / "openvpn"
        cfg.mkdir(parents=True)
        (cfg / "ovpn").write_text("remote 203.0.113.5\n")
        (cfg / "pass").write_text("x\n")
        return er.Egress(er.load("openvpn"), er.slot("openvpn"), FakeSystem())

    def test_units_run_the_client_unprivileged_with_its_credentials(self, env):
        e = self.egress(env)
        _, files = er.inputs_of(e)
        units = er.dropins(e, files)
        client = units["shunt-driver-client@openvpn.service"]
        assert "User=shunt-openvpn\n" in client and "User=root" not in client
        assert "AmbientCapabilities=CAP_NET_ADMIN\n" in client and "DeviceAllow=/dev/net/tun rw" in client
        assert '"/usr/sbin/openvpn" "--config" "/run/shunt-driver/openvpn/client.ovpn"' in client
        assert "LoadCredential=ovpn:%s" % (env / "config/egress/openvpn/ovpn") in client
        assert "LoadCredential=pass:" in client and "LoadCredential=user:" not in client  # none given
        adapter = units["shunt-driver-adapter@openvpn.service"]
        assert "NetworkNamespacePath=/run/netns/openvpn" in adapter and "AmbientCapabilities=\n" in adapter

    def test_routes_go_through_the_tunnel_with_the_servers_via_the_veth(self, env):
        e = self.egress(env)
        cmds = er.routes(e, {"ENDPOINTS": "198.51.100.7,203.0.113.5", "MTU": "1400"})
        assert ("ip", "-n", "openvpn", "link", "set", "ovpn0", "mtu", "1400", "up") in cmds
        for ep in ("198.51.100.7", "203.0.113.5"):
            assert ("ip", "-n", "openvpn", "route", "add", ep + "/32", "via", e.slot.host) in cmds
        assert cmds[-1] == ("ip", "-n", "openvpn", "route", "replace", "default", "dev", "ovpn0")
        assert not any("addr" in c for c in cmds)             # OpenVPN sets its own address

    def test_without_the_program_nothing_is_built(self, env):
        e = self.egress(env)
        e.sys = FakeSystem()
        e.sys.missing = ("/usr/sbin/openvpn",)
        with pytest.raises(RuntimeError, match="/usr/sbin/openvpn is not installed"):
            er.setup(e, [])
        assert not any(c[:3] == ("ip", "link", "add") or c[:3] == ("ip", "netns", "add") for c in e.sys.calls)
