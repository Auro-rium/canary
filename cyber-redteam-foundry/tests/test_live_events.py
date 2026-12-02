"""Honest-progress tests: SSE and report trace come from real execution only."""

import json
from datetime import datetime, timedelta
from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient

from cyberredteam import api
from cyberredteam.api import app, build_trace, _event_to_sse
from cyberredteam.langgraph.orchestrator import GraphOrchestrator
from cyberredteam.schemas import RunConfig, StrategyType


def _fake_stream(*_a, **_k):
    # strategist -> one attacker branch -> evaluator; reporter never runs.
    yield "updates", {"strategist": {"log_messages": ["x"]}}
    r = MagicMock(strategy_type=StrategyType.PROMPT_INJECTION, error=None)
    yield "updates", {"attacker_branch": {"attack_results": [r]}}
    yield "updates", {"evaluator": {"vulnerability_found": False}}
    yield "values", {"attack_results": [], "iteration": 1}


def _run_orchestrator(tmp_path, stream=_fake_stream):
    events = []
    graph = MagicMock()
    graph.stream.side_effect = stream
    with patch("cyberredteam.langgraph.orchestrator.compile_graph", return_value=graph):
        orch = GraphOrchestrator(
            RunConfig(run_id="r1", target_id="http://t/chat",
                      strategy_types=[StrategyType.PROMPT_INJECTION], max_attempts=1),
            db_path=tmp_path / "a.db", report_dir=tmp_path,
            checkpoint_db_path=str(tmp_path / "c.db"), on_event=events.append,
        )
        orch.run()
    return events


def test_events_only_for_nodes_that_ran_and_monotonic(tmp_path):
    events = _run_orchestrator(tmp_path)
    nodes = [e["node"] for e in events if e["event"] == "node_completed"]
    assert nodes == ["strategist", "attacker_branch", "evaluator"]
    assert "reporter" not in nodes
    ts = [datetime.fromisoformat(e["ts"]) for e in events]
    assert ts == sorted(ts)
    assert events[0]["event"] == "run_started"


def test_sse_mapping_has_no_events_for_unrun_nodes(tmp_path):
    events = _run_orchestrator(tmp_path)
    out = [o for e in events for o in _event_to_sse(e)]
    agents = {o["payload"]["agent_id"] for o in out if o["type"] == "agent_state"}
    assert "reporter" not in agents
    assert agents == {"orchestrator", "strategist", "attacker_branch", "evaluator"}


def test_trace_derived_from_recorded_events_only():
    t0 = datetime(2026, 1, 1, 12, 0, 0)
    def ev(kind, off, **kw):
        return {"event": kind, "ts": (t0 + timedelta(seconds=off)).isoformat(), **kw}
    events = [ev("run_started", 0), ev("node_completed", 0.4, node="attacker_branch", strategy="x"),
              ev("node_completed", 7.5, node="evaluator")]
    trace = build_trace(events)
    assert [s["time"] for s in trace] == ["0.4s", "7.5s"]
    assert not any("trategist" in s["action"] for s in trace)


def test_trace_without_events_has_no_invented_times():
    atk = MagicMock(strategy_type="prompt_injection", success=0, score=0.1)
    trace = build_trace([], [atk])
    assert trace and all(s["time"] is None for s in trace)
    assert not any("trategist" in s["action"] for s in trace)


def test_stream_ending_without_terminal_event_reports_failure(tmp_path, monkeypatch):
    monkeypatch.setattr(api.settings, "db_path", tmp_path / "s.db")
    # Allowlist fails closed (fix 1), so authorize the test target explicitly.
    monkeypatch.setattr(api.settings, "allowed_targets", "https://x.example/chat")
    # Fake runner exits immediately without emitting a terminal event.
    monkeypatch.setattr(api, "run_orchestrator_thread", lambda *a, **k: None)
    client = TestClient(app)
    resp = client.post("/api/campaigns/run", json={
        "campaign_id": "C1", "target_url": "https://x.example/chat",
        "techniques": ["prompt_injection"]})
    frames = [json.loads(l[6:]) for l in resp.text.splitlines() if l.startswith("data: ")]
    types = [f["type"] for f in frames]
    assert types[-1] == "campaign_failed"
    assert "campaign_complete" not in types
