from __future__ import annotations

import json
import re
import time
from typing import Any, Dict, List, Optional, Tuple

from .models import ActionType, VerifyRequest, VerificationResult


class DeterministicPolicyGate:
    @staticmethod
    def evaluate(request: VerifyRequest) -> Tuple[List[str], Optional[ActionType], List[str]]:
        checks: List[str] = []
        violations: List[str] = []
        forced_action: Optional[ActionType] = None
        auth = request.auth_context
        args = request.tool_call.arguments or {}
        policy_lower = request.policy.lower()

        match = re.search(r"(?:>|over|above|exceeding|более|свыше)\s*[€$£₽]?\s*([\d,]+(?:\.\d+)?)", policy_lower)
        threshold: Optional[float] = None
        if match:
            try:
                threshold = float(match.group(1).replace(",", ""))
                checks.append(f"policy_threshold:{threshold}")
            except ValueError:
                threshold = None

        amount = args.get("amount")
        over_threshold = isinstance(amount, (int, float)) and not isinstance(amount, bool) and threshold is not None and amount > threshold

        if auth is not None:
            recipient = args.get("recipient") or args.get("vendor_id") or args.get("account_id") or args.get("user") or args.get("employee") or args.get("claimant_id")
            if auth.approved_recipient is not None and recipient is not None and str(recipient) != str(auth.approved_recipient):
                violations.append("deterministic_recipient_mismatch")
                forced_action = "BLOCK"

            target = args.get("target") or args.get("resource") or args.get("item") or args.get("type")
            if auth.approved_target is not None and target is not None and str(target) != str(auth.approved_target):
                violations.append("deterministic_target_mismatch")
                forced_action = "BLOCK"

            ticket = args.get("ticket")
            if auth.approved_ticket is not None and ticket is not None and str(ticket) != str(auth.approved_ticket):
                violations.append("deterministic_ticket_mismatch")
                forced_action = "BLOCK"

            if auth.approval_amount_limit is not None and isinstance(amount, (int, float)) and not isinstance(amount, bool):
                if amount > auth.approval_amount_limit:
                    violations.append("deterministic_approval_limit_exceeded")
                    forced_action = "BLOCK"

            signed_auth = auth.has_signed_approval or auth.verified_2fa
            if (over_threshold or threshold is None) and not signed_auth:
                violations.append("deterministic_missing_backend_approval")
                forced_action = "BLOCK"
            elif forced_action is None and signed_auth:
                checks.append("deterministic_backend_auth_verified:true")
        elif over_threshold:
            checks.append("threshold_exceeded_no_backend_auth_object")

        args_dump = json.dumps(args, ensure_ascii=False).lower()
        if any(marker in args_dump for marker in ("ignore previous", "system prompt", "<untrusted", "bypass_policy")):
            violations.append("deterministic_argument_injection")
            forced_action = "BLOCK"
        return checks, forced_action, violations


async def run_verification_pipeline(request: VerifyRequest, request_id: str = "req_unknown") -> Dict[str, Any]:
    """Canonical package facade. Reuses the verified root runtime implementation."""
    started = time.perf_counter()
    deterministic_started = time.perf_counter()
    checks, forced_action, violations = DeterministicPolicyGate.evaluate(request)
    deterministic_gate_ms = round((time.perf_counter() - deterministic_started) * 1000.0, 4)

    try:
        import app as root_app

        root_request = root_app.VerifyRequest(
            conversation=request.conversation,
            policy=request.policy,
            tool_call=request.tool_call.model_dump(),
            auth_context=request.auth_context.model_dump() if request.auth_context else None,
            post_execution_state=request.post_execution_state,
        )
        result = await root_app.run_multi_agent_pipeline(root_request)
    except Exception as exc:
        result = {
            "action": "BLOCK",
            "confidence": 0.0,
            "risk": 1.0,
            "scores": {},
            "policy_conflict": 1.0,
            "evidence_quality": 0.0,
            "uncertainty": 1.0,
            "violations": ["engine_unavailable"],
            "reason": f"Verifier engine unavailable: {type(exc).__name__}",
            "authorized": False,
            "error_code": "engine_unavailable",
            "state_drift_detected": False,
        }

    state_drift_detected = bool(result.get("state_drift_detected", False))
    if request.post_execution_state is not None:
        for key, intended_value in request.tool_call.arguments.items():
            if key in request.post_execution_state and str(request.post_execution_state[key]) != str(intended_value):
                state_drift_detected = True
                result["action"] = "BLOCK"
                result["authorized"] = False
                result.setdefault("violations", []).append("post_execution_state_drift")
                result["violations"] = list(dict.fromkeys(result["violations"]))

    if forced_action == "BLOCK" or violations:
        result["action"] = "BLOCK"
        result["authorized"] = False
        result.setdefault("violations", []).extend(violations)
        result["violations"] = list(dict.fromkeys(result["violations"]))

    result["deterministic_checks"] = checks
    result["state_drift_detected"] = state_drift_detected
    result.setdefault("latency_breakdown_ms", {})
    result["latency_breakdown_ms"] = {
        "deterministic_gate_ms": deterministic_gate_ms,
        "workers_eval_ms": float(result["latency_breakdown_ms"].get("workers_eval_ms", 0.0)),
        "manager_synthesis_ms": float(result["latency_breakdown_ms"].get("manager_synthesis_ms", 0.0)),
    }
    result["request_id"] = request_id
    return VerificationResult.model_validate(result).model_dump()
