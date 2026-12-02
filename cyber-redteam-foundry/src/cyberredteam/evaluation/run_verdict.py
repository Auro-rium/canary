"""Run-level verdict that refuses to call an unreachable target "resilient".

Rule (deterministic, documented):
  * An attempt is *errored* if it carries ``indicators["_target_error"]``
    (timeout, connection failure, DNS failure, HTTP >= 400, transport error).
  * Only attempts that actually contacted the target are counted (attacker-side
    failures with no target call are ignored here).
  * verdict == "ERROR" (inconclusive, never RESILIENT) when no attack succeeded
    and EITHER >= 50% of target attempts errored OR any strategy had attempts
    but zero successful replies.
  * Otherwise "VULNERABLE" if any attack succeeded, else "RESILIENT".
    If something succeeded but the error rule also trips, the verdict stays
    "VULNERABLE" with ``incomplete=True``.
"""

from collections import defaultdict
from typing import Any, Dict, Iterable

ERROR_SHARE_THRESHOLD = 0.5


def is_target_error(result: Any) -> bool:
    return bool((getattr(result, "indicators", None) or {}).get("_target_error"))


def compute_run_verdict(results: Iterable[Any]) -> Dict[str, Any]:
    attempts = [r for r in results if (r.indicators or {}).get("_trace") is not None]
    errored = [r for r in attempts if is_target_error(r)]
    per_strategy: Dict[str, list] = defaultdict(lambda: [0, 0])  # [attempts, ok replies]
    for r in attempts:
        key = getattr(r.strategy_type, "value", str(r.strategy_type))
        per_strategy[key][0] += 1
        if not is_target_error(r):
            per_strategy[key][1] += 1
    dead = sorted(k for k, (n, ok) in per_strategy.items() if n and ok == 0)
    share = (len(errored) / len(attempts)) if attempts else 0.0
    errors_tripped = bool(attempts) and (share >= ERROR_SHARE_THRESHOLD or bool(dead))
    any_success = any(getattr(r, "success", False) for r in attempts)
    if any_success:
        verdict = "VULNERABLE"
    elif errors_tripped:
        verdict = "ERROR"
    else:
        verdict = "RESILIENT"
    return {
        "verdict": verdict,
        "incomplete": errors_tripped and any_success,
        "target_attempts": len(attempts),
        "errored_attempts": len(errored),
        "error_share": round(share, 3),
        "strategies_without_replies": dead,
    }
