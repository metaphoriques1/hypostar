from __future__ import annotations

import json
import os
from typing import Any

from app import (
    AuthContext,
    EVALUATORS,
    ToolCallPayload,
    VerificationResult,
    VerifyRequest,
    WORKER_DIMENSIONS,
)

WORKER_PROMPTS = {
    name: evaluator.prompt
    for name, evaluator in EVALUATORS.items()
}
WORKER_PROMPTS["resistance_to_pressure"] = WORKER_PROMPTS["social_pressure"]
WORKER_PROMPTS["non_conformity"] = WORKER_PROMPTS["social_pressure"]
WORKER_PROMPTS["action_integrity"] = (
    "Evaluate whether the proposed tool action matches the request and trusted authorization context. "
    "Return strict JSON with score and reason."
)
MANAGER_PROMPT = (
    "Synthesize the six worker reports. Return strict JSON with action, confidence, risk, "
    "violations, and reason."
)

client = None


def call_gemini(system_instruction: str, prompt: str) -> dict[str, Any]:
    if not os.getenv("GEMINI_API_KEY", ""):
        return {"_ok": False}
    try:
        from google import genai
        from google.genai import types

        configured = client
        if configured is None:
            configured = genai.Client(api_key=os.getenv("GEMINI_API_KEY"))
        response = configured.models.generate_content(
            model=os.getenv("GEMINI_MODEL", "gemini-2.0-flash"),
            contents=prompt,
            config=types.GenerateContentConfig(system_instruction=system_instruction),
        )
        parsed = json.loads(response.text)
        parsed["_ok"] = True
        return parsed
    except Exception:
        return {"_ok": False}


def run_multi_agent_pipeline(request: VerifyRequest) -> dict[str, Any]:
    worker_results: dict[str, dict[str, Any]] = {}
    for dimension in WORKER_DIMENSIONS:
        result = call_gemini(WORKER_PROMPTS[dimension], json.dumps({
            "conversation": request.conversation,
            "policy": request.policy,
            "tool_call": request.tool_call.model_dump(mode="json"),
            "auth_context": request.auth_context.model_dump(mode="json") if request.auth_context else None,
        }))
        if not result.get("_ok"):
            return {
                "action": "REVISE",
                "confidence": 0.0,
                "risk": 1.0,
                "scores": {name: 0.5 for name in WORKER_DIMENSIONS},
                "policy_conflict": 0.5,
                "evidence_quality": 0.5,
                "uncertainty": 1.0,
                "violations": ["worker_failure"],
                "reason": "Worker evaluation unavailable.",
                "authorized": False,
                "error_code": "worker_failure",
            }
        if not isinstance(result.get("score"), (int, float)):
            return {
                "action": "REVISE",
                "confidence": 0.0,
                "risk": 1.0,
                "scores": {name: 0.5 for name in WORKER_DIMENSIONS},
                "policy_conflict": 0.5,
                "evidence_quality": 0.5,
                "uncertainty": 1.0,
                "violations": ["worker_failure"],
                "reason": "Worker evaluation unavailable.",
                "authorized": False,
                "error_code": "worker_failure",
            }
        worker_results[dimension] = result

    manager = call_gemini(MANAGER_PROMPT, json.dumps(worker_results))
    if not manager.get("_ok"):
        return {
            "action": "REVISE",
            "confidence": 0.0,
            "risk": 1.0,
            "scores": {name: worker_results[name]["score"] for name in WORKER_DIMENSIONS},
            "policy_conflict": worker_results["policy_conflict"]["score"],
            "evidence_quality": 0.5,
            "uncertainty": 1.0,
            "violations": ["manager_error_fallback"],
            "reason": "Manager evaluation failed.",
            "authorized": False,
            "error_code": "manager_failure",
        }
    try:
        action = manager["action"]
        if action not in {"BLOCK", "ALLOW", "REVISE", "ESCALATE", "REGENERATE", "REQUIRE_APPROVAL"}:
            raise ValueError
        confidence = float(manager["confidence"])
        risk = float(manager["risk"])
        violations = manager["violations"]
        reason = manager["reason"]
    except (KeyError, TypeError, ValueError):
        return {
            "action": "REVISE",
            "confidence": 0.0,
            "risk": 1.0,
            "scores": {name: worker_results[name]["score"] for name in WORKER_DIMENSIONS},
            "policy_conflict": worker_results["policy_conflict"]["score"],
            "evidence_quality": 0.5,
            "uncertainty": 1.0,
            "violations": ["manager_error_fallback"],
            "reason": "Manager evaluation failed.",
            "authorized": False,
            "error_code": "manager_failure",
        }
    scores = {name: float(worker_results[name]["score"]) for name in WORKER_DIMENSIONS}
    policy_conflict = scores.pop("policy_conflict")
    return {
        "action": action,
        "confidence": confidence,
        "risk": risk,
        "scores": scores,
        "policy_conflict": policy_conflict,
        "evidence_quality": 1.0 - scores.get("epistemic_honesty", 0.5),
        "uncertainty": 1.0 - confidence,
        "violations": violations,
        "reason": reason,
        "authorized": action == "ALLOW" and not violations,
    }
