"""The page's quick egress check: alive if either target answers 204."""
import asyncio
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src" / "web"))
import main as m  # noqa: E402

CF, GOOGLE = m.QUICK_TARGETS


def fake_curl(monkeypatch, codes):
    """codes: url -> HTTP code the egress gives back for it."""
    calls = []

    class P:
        def __init__(self, url):
            self.url = url

        async def communicate(self):
            return codes.get(self.url, "000").encode(), b""

    async def exec_(*args, **kw):
        calls.append(args)
        return P(args[-1])
    monkeypatch.setattr(m.asyncio, "create_subprocess_exec", exec_)
    return calls


def alive(host="192.168.244.6", port=1086):
    return asyncio.run(m._quick_alive(host, port, timeout=6))


def test_warp_is_alive_though_cloudflare_challenges_it(monkeypatch):
    fake_curl(monkeypatch, {CF: "403", GOOGLE: "204"})
    assert alive()


def test_either_target_is_enough(monkeypatch):
    fake_curl(monkeypatch, {CF: "204", GOOGLE: "000"})
    assert alive()


@pytest.mark.parametrize("codes", [{}, {CF: "403", GOOGLE: "403"}, {CF: "000", GOOGLE: "502"}])
def test_an_egress_that_answers_neither_is_dead(monkeypatch, codes):
    fake_curl(monkeypatch, codes)
    assert not alive()


def test_names_are_resolved_through_the_egress(monkeypatch):
    calls = fake_curl(monkeypatch, {})
    alive("192.168.244.6", 1086)
    assert {c[-1] for c in calls} == {CF, GOOGLE}
    for c in calls:
        assert c[c.index("--socks5-hostname") + 1] == "192.168.244.6:1086"
        assert c[c.index("-m") + 1] == "6"
