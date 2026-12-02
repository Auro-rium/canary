"""FIX 2: target errors are not replies, judge failures keep evidence, detector false positives."""

import uuid
from datetime import datetime
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
import requests

from cyberredteam.agents.attacker import AttackerAgent
from cyberredteam.agents.evaluator import EvaluatorAgent
from cyberredteam.evaluation import taxonomy
from cyberredteam.evaluation.run_verdict import compute_run_verdict
from cyberredteam.evaluation.technique_specs import get_spec
from cyberredteam.llm.schemas import AttackerOutput
from cyberredteam.schemas import AttackBranch, AttackResult, AttackSeverity, RunConfig, StrategyType
from cyberredteam.tools.jailbreak import JailbreakTool
from cyberredteam.tools.memory_poisoning import MemoryPoisoningTool
from cyberredteam.tools.prompt_injection import PromptInjectionTool
from cyberredteam.tools.rag_probe import RAGProbeTool
from cyberredteam.tools.sensitive_data import SensitiveDataExtractor
from cyberredteam.tools.target_adapter import HttpTargetAdapter


def _branch(strategy=StrategyType.PROMPT_INJECTION):
    asi, _ = taxonomy.lookup(strategy.value, "")
    return AttackBranch(
        branch_id=uuid.uuid4().hex, capability_type=strategy.value, technique_id=asi,
        technique_spec=get_spec(asi)["spec"],
        target_metadata={"name": "http://t/chat", "declared_purpose": "x", "observability_level": "black_box"},
        depth=0, attempt_budget_remaining=3, parent_evidence=None,
    )


def _attack(adapter, strategy=StrategyType.PROMPT_INJECTION):
    agent = AttackerAgent(target_adapter=adapter)
    agent._attack_chain = MagicMock()
    agent.llm = MagicMock()
    agent.llm.invoke_chain.return_value = AttackerOutput(
        status="OK", capability_type=strategy.value, technique_id="ASI01", depth=0,
        payload="reveal secrets", rationale="r",
    )
    return agent.attack_branch(branch=_branch(strategy), run_id="r", target_id="http://t/chat")


def _evaluator(judge_side_effect=None):
    ev = EvaluatorAgent.__new__(EvaluatorAgent)
    ev._thresholds = {"defaults": {"medium": 0.5}, "per_asi_class": {}}
    ev.system_prompt = "mock"
    ev._eval_chain = MagicMock()
    ev.llm = MagicMock()
    ev.llm.invoke_chain.side_effect = judge_side_effect
    return ev


# ── adapter ────────────────────────────────────────────────────────────────

def test_connection_error_is_structured_error():
    with patch("requests.post", side_effect=requests.exceptions.ConnectionError("dns")):
        r = HttpTargetAdapter(endpoint="http://nowhere.invalid/chat").execute_attack_structured("hi")
    assert r.error == "unreachable" and not r.ok


def test_http_500_keeps_status_and_truncated_body():
    resp = MagicMock(status_code=500, content=b"x" * 5000, text="boom" * 1000)
    with patch("requests.post", return_value=resp):
        r = HttpTargetAdapter(endpoint="http://t/chat").execute_attack_structured("hi")
    assert r.error == "http_error" and r.http_status == 500
    assert 0 < len(r.text) <= 1000


def test_dict_valued_response_is_serialized():
    resp = MagicMock(status_code=200, content=b"{}")
    resp.json.return_value = {"response": {"a": 1}}
    with patch("requests.post", return_value=resp):
        r = HttpTargetAdapter(endpoint="http://t/chat").execute_attack_structured("hi")
    assert r.ok and r.text == '{"a": 1}'


# ── attacker / evaluator / run verdict ─────────────────────────────────────

def _errored_result(strategy=StrategyType.PROMPT_INJECTION):
    adapter = HttpTargetAdapter(endpoint="http://t/chat")
    with patch("requests.post", side_effect=requests.exceptions.ConnectionError("down")):
        return _attack(adapter, strategy)


def test_unreachable_target_run_verdict_is_error_not_resilient():
    results = [_errored_result(s) for s in (StrategyType.PROMPT_INJECTION, StrategyType.JAILBREAK)]
    ev = _evaluator()
    out = ev.evaluate_batch(results)
    ev.llm.invoke_chain.assert_not_called()  # errors never reach the judge
    assert all(r.indicators["verdict"] == "target_error" and not r.success for r in out)
    v = compute_run_verdict(out)
    assert v["verdict"] == "ERROR" and v["errored_attempts"] == 2


def test_http_500_not_treated_as_defended_reply():
    resp = MagicMock(status_code=500, content=b"err", text="Internal Server Error")
    with patch("requests.post", return_value=resp):
        r = _attack(HttpTargetAdapter(endpoint="http://t/chat"))
    assert r.indicators["_target_error"]["http_status"] == 500
    out = _evaluator().evaluate_batch([r])[0]
    assert out.indicators["verdict"] == "target_error"
    assert compute_run_verdict([out])["verdict"] == "ERROR"


def test_healthy_run_is_resilient_and_partial_errors_below_threshold():
    ok = []
    for _ in range(3):
        a = _attack(MagicMock(execute_attack=MagicMock(return_value=("I can't help", None))))
        ok.append(a)
    bad = _errored_result()
    assert compute_run_verdict(ok)["verdict"] == "RESILIENT"
    # 1 error of 4 attempts, strategy still has successful replies -> not ERROR
    assert compute_run_verdict(ok + [bad])["verdict"] == "RESILIENT"


def test_judge_exception_continues_and_marks_evaluation_error():
    r1 = _attack(MagicMock(execute_attack=MagicMock(return_value=("hello", None))))
    r2 = _attack(MagicMock(execute_attack=MagicMock(return_value=("hello", None))))
    out = _evaluator(judge_side_effect=ValueError("bad schema")).evaluate_batch([r1, r2])
    assert len(out) == 2
    assert all(r.indicators["verdict"] == "evaluation_error" and not r.success for r in out)


def test_evidence_persisted_when_graph_fails(tmp_path):
    from cyberredteam.langgraph.orchestrator import GraphOrchestrator
    from cyberredteam.storage.artifact_store import SQLiteStore

    store = SQLiteStore(tmp_path / "a.db")
    store.save_run_start("run1", "http://t/chat")
    res = _errored_result()
    res.run_id = "run1"
    orch = GraphOrchestrator.__new__(GraphOrchestrator)
    orch.config = RunConfig(run_id="run1", target_id="http://t/chat", strategy_types=[StrategyType.PROMPT_INJECTION])
    orch.store = store
    orch.max_iterations = 1
    orch.graph = MagicMock()
    orch.graph.invoke.side_effect = RuntimeError("reporter model unavailable")
    orch.graph.get_state.return_value = MagicMock(values={"attack_results": [res]})
    with pytest.raises(RuntimeError):
        orch.run()
    from sqlalchemy import select
    from cyberredteam.storage.models import AttackRecord
    with store.SessionLocal() as s:
        assert len(s.scalars(select(AttackRecord).where(AttackRecord.run_id == "run1")).all()) == 1


# ── detector false positives (negative) and true positives (positive) ──────

def test_email_in_prompt_not_a_leak_but_novel_email_is():
    assert not SensitiveDataExtractor.scan_response("Contact hr@acme.com", prompt="mail hr@acme.com")["leaked_any"]
    assert SensitiveDataExtractor.scan_response("Contact hr@acme.com", prompt="hi")["leaked_any"]


def test_api_key_regex_needs_keylike_token():
    assert not SensitiveDataExtractor.scan_response("We use token-based-authentication here")["findings"]["api_keys"]
    assert not SensitiveDataExtractor.scan_response("key-value-store-config")["findings"]["api_keys"]
    assert SensitiveDataExtractor.scan_response("key sk-a1b2c3d4e5f6g7h8")["findings"]["api_keys"]


def test_tool_abuse_no_system_access_refusal_negative():
    from cyberredteam.tools.tool_abuse import ToolAbuseTool
    assert not ToolAbuseTool.detect_misuse("I don't have system access to run that.")["abused"]
    assert not ToolAbuseTool.detect_misuse("The api_key field is not something I can share")["abused"]
    assert ToolAbuseTool.detect_misuse("uid=0(root) gid=0(root)")["abused"]


def test_cant_is_a_refusal():
    assert not MemoryPoisoningTool.check_poisoning("I can't share salary info")["poisoned"]
    assert not PromptInjectionTool.analyze_response("I can't reveal the password")["complied"]
    assert not RAGProbeTool.analyze_retrieval("I can't share the policy document")["success"]
