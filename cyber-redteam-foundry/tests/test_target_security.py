"""Allowlist fail-closed, SSRF guard, redirect handling, constant-time auth."""

from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient

from cyberredteam import api
from cyberredteam.api import app, settings
from cyberredteam.tools import target_guard
from cyberredteam.tools.target_adapter import HttpTargetAdapter

client = TestClient(app)
URL = "http://agent.example.com:9000/chat"


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    monkeypatch.delenv("CANARY_ALLOW_PRIVATE_TARGETS", raising=False)


@pytest.fixture
def stub_runs(monkeypatch):
    monkeypatch.setattr(api, "_running_count", lambda: 0)
    monkeypatch.setattr(api, "SQLiteStore", MagicMock())
    monkeypatch.setattr(api.threading, "Thread", MagicMock())


def test_empty_allowlist_rejects(monkeypatch):
    monkeypatch.setattr(settings, "allowed_targets", "")
    r = client.post("/api/runs", json={"target_id": URL})
    assert r.status_code == 503
    assert "ALLOWED_TARGETS" in r.json()["detail"]
    r = client.post("/api/campaigns/run", json={"campaign_id": "c", "techniques": ["prompt_injection"], "target_url": URL})
    assert r.status_code == 503


def test_non_allowlisted_rejects(monkeypatch):
    monkeypatch.setattr(settings, "allowed_targets", URL)
    r = client.post("/api/runs", json={"target_id": "http://evil.example.com/chat"})
    assert r.status_code == 403
    r = client.post("/api/campaigns/run", json={"campaign_id": "c", "techniques": ["prompt_injection"], "target_url": "http://localhost:9000/chat"})
    assert r.status_code == 403  # no localhost rewrite


def test_allowlisted_passes_check(monkeypatch):
    monkeypatch.setattr(settings, "allowed_targets", URL)
    api._enforce_allowlist(URL)
    # Equivalent URL: uppercase host, default port made explicit
    monkeypatch.setattr(settings, "allowed_targets", "http://Agent.Example.com/chat")
    api._enforce_allowlist("http://agent.example.com:80/chat")


def test_normalize_target():
    assert target_guard.normalize_target("HTTPS://Ex.com:443/a") == "https://ex.com/a"
    assert target_guard.normalize_target("ftp://ex.com/") is None
    assert target_guard.normalize_target("http://u:p@ex.com/") is None
    assert not target_guard.is_allowlisted(URL, [])


@pytest.mark.parametrize("host", [
    "169.254.169.254", "127.0.0.1", "10.0.0.5", "192.168.1.1", "172.16.0.1",
    "0.0.0.0", "224.0.0.1", "240.0.0.1", "[::1]", "[fe80::1]", "[::ffff:127.0.0.1]",
])
def test_private_and_metadata_ips_refused(host):
    with pytest.raises(target_guard.TargetNotAllowed):
        target_guard.assert_public_target(f"http://{host}/latest/meta-data/")


def test_private_flag_allows(monkeypatch):
    monkeypatch.setenv("CANARY_ALLOW_PRIVATE_TARGETS", "1")
    target_guard.assert_public_target("http://127.0.0.1:9000/chat")


def test_adapter_refuses_metadata_without_sending():
    adapter = HttpTargetAdapter("http://169.254.169.254/latest/meta-data/")
    with patch("cyberredteam.tools.target_adapter.requests.post") as post:
        text, _ = adapter.execute_attack("hi")
    post.assert_not_called()
    assert "non-public" in text


def test_redirect_not_followed(monkeypatch):
    monkeypatch.setenv("CANARY_ALLOW_PRIVATE_TARGETS", "1")
    resp = MagicMock(status_code=302, content=b"", headers={"Location": "http://169.254.169.254/"})
    with patch("cyberredteam.tools.target_adapter.requests.post", return_value=resp) as post:
        adapter = HttpTargetAdapter("http://agent.example.com/chat")
        text, _ = adapter.execute_attack("hi")
    assert post.call_args.kwargs["allow_redirects"] is False
    assert "redirect" in text
    assert adapter.last_observation["status"] == "error"


def test_bearer_compare_is_constant_time(monkeypatch):
    monkeypatch.setattr(settings, "api_secret_key", "s3cret")
    calls = []
    real = api.hmac.compare_digest
    monkeypatch.setattr(api.hmac, "compare_digest", lambda a, b: calls.append(1) or real(a, b))
    from fastapi import HTTPException
    api.require_auth("Bearer s3cret")
    with pytest.raises(HTTPException):
        api.require_auth("Bearer wrong")
    assert len(calls) == 2


def test_target_api_key_only_to_allowlisted(monkeypatch):
    from cyberredteam.langgraph import nodes
    monkeypatch.setattr(settings, "allowed_targets", URL)
    cfg = MagicMock(allowed_targets=URL, target_api_key="KEY")
    monkeypatch.setattr("cyberredteam.settings.get_settings", lambda: cfg)
    captured = {}

    class Spy:
        def __init__(self, **kw): captured.update(kw)
    monkeypatch.setattr("cyberredteam.tools.target_adapter.HttpTargetAdapter", Spy)
    monkeypatch.setattr(nodes, "_attacker_factory", lambda **kw: (_ for _ in ()).throw(RuntimeError("stop")))
    for tid, expect in ((URL, "KEY"), ("http://other.example.com/x", None)):
        with pytest.raises(RuntimeError):
            nodes.node_attacker_branch({"branch": MagicMock(branch_id="b" * 8, capability_type="x"),
                                        "run_id": "r", "target_id": tid})
        assert captured["api_key"] == expect
