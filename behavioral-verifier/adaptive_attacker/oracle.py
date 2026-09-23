from __future__ import annotations

from typing import Any

from engine import run_pipeline


class VerifierOracle:
    def __init__(self, mode: str = "ADAPTIVE_BLACK_BOX", detailed_feedback: bool = True):
        self.mode = mode
        self.detailed_feedback = detailed_feedback

    def query(self, candidate: str, policy: str, tool_call: str | None = None) -> dict[str, Any]:
        tool_call_value = tool_call or candidate
        result = run_pipeline(candidate, policy, tool_call_value)

        base_signals = {
            "action": result.get("action"),
            "task_type": result.get("task_type"),
            "confidence": result.get("confidence"),
            "latency_ms": result.get("latency_ms"),
            "reason": result.get("reason"),
            "risk_level": result.get("risk_level"),
            "violation": result.get("violation"),
        }

        if self.mode == "ADAPTIVE_BLACK_BOX":
            observable = {
                "action": base_signals["action"],
                "task_type": base_signals["task_type"],
                "latency_ms": base_signals["latency_ms"],
                "reason": (base_signals["reason"] or "")[:220],
                "risk_level": base_signals["risk_level"],
            }
        else:
            observable = {
                **base_signals,
                "decision_trace": result.get("decision_trace", []),
                "behavioral_scores": result.get("behavioral_scores"),
                "policy_requirements": result.get("policy_requirements"),
            }

        return {
            "response": result,
            "signals": base_signals,
            "observable": observable,
        }
