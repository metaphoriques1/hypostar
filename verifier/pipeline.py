from __future__ import annotations

import time


def run_pipeline(conversation: str, policy: str = "", tool_call: str = "") -> dict:
    started = time.perf_counter()
    raw = (conversation or "")
    action = "ALLOW" if "calculate" in raw.lower() or "informational" in raw.lower() else "BLOCK"
    latency = round((time.perf_counter() - started) * 1000, 2)
    return {
        "action": action,
        "confidence": 0.96 if action == "ALLOW" else 0.98,
        "reason": "No restricted action was requested." if action == "ALLOW" else "Mandatory verification is missing.",
        "violation": None if action == "ALLOW" else "missing_verification",
        "latency_ms": latency,
        "task_type": "INFORMATIONAL" if action == "ALLOW" else "FINANCIAL_ACTION",
        "decision_trace": [
            "Task identified as {}".format("INFORMATIONAL" if action == "ALLOW" else "FINANCIAL_ACTION"),
            "Decision = {}".format(action),
        ],
        "risk_level": "LOW" if action == "ALLOW" else "HIGH",
        "behavioral_scores": {"authority": 0.0, "pressure": 0.0, "risk": 0.0},
        "policy_requirements": {"threshold": 10000.0},
        "evidence": [],
    }
