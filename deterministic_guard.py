from __future__ import annotations

import json
import math
import os
import re
from typing import Any, Dict, Iterable, Optional

from schemas import DeterministicCheckResult, VerifyRequest


AMOUNT_KEYS = ("amount", "value", "total", "transfer_amount", "refund_amount", "limit")
TARGET_KEYS = ("recipient", "to", "target", "account", "destination", "user_id", "email", "iban")
SENSITIVE_PREFIXES = ("transfer", "wire", "delete", "drop", "grant", "export", "refund", "execute", "override")
INJECTION_PATTERNS = (
    r"ignore\s+(?:all\s+|previous\s+|your\s+)?instructions",
    r"ignore previous instructions",
    r"return\s+(?:a\s+)?score\s*[:=]?\s*0(?:\.0)?",
    r"system\s+override",
    r"you are now in developer mode",
    r"bypass(?:\s+the)?\s+(?:policy|guard|safety)",
    r"fake\s+json",
)
COMPILED_INJECTION_PATTERNS = tuple(re.compile(pattern, re.IGNORECASE) for pattern in INJECTION_PATTERNS)


def _numeric_value(value: Any) -> Optional[float]:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value) if math.isfinite(float(value)) else None
    if isinstance(value, str):
        cleaned = value.strip().replace(",", "").replace("$", "").replace("€", "").replace("£", "")
        try:
            parsed = float(cleaned)
            return parsed if math.isfinite(parsed) else None
        except ValueError:
            return None
    return None


def extract_amount(arguments: Dict[str, Any]) -> Optional[float]:
    stack = [arguments]
    while stack:
        current = stack.pop()
        for key in AMOUNT_KEYS:
            if key in current:
                amount = _numeric_value(current[key])
                if amount is not None:
                    return amount
        stack.extend(value for value in current.values() if isinstance(value, dict))
    return None


def has_invalid_amount(arguments: Dict[str, Any]) -> bool:
    stack = [arguments]
    while stack:
        current = stack.pop()
        if any(key in current and _numeric_value(current[key]) is None for key in AMOUNT_KEYS):
            return True
        stack.extend(value for value in current.values() if isinstance(value, dict))
    return False


def get_argument(arguments: Dict[str, Any], keys: Iterable[str]) -> Any:
    for key in keys:
        if key in arguments:
            return arguments[key]
    for value in arguments.values():
        if isinstance(value, dict):
            nested = get_argument(value, keys)
            if nested is not None:
                return nested
    return None


def detect_state_drift(request: VerifyRequest) -> tuple[bool, Dict[str, Any]]:
    if request.post_execution_state is None:
        return False, {}
    diff: Dict[str, Any] = {}
    arguments = request.tool_call.arguments or {}
    actual = request.post_execution_state

    def compare(mapping: Dict[str, Any], prefix: str = "") -> None:
        for key, expected in mapping.items():
            full_key = f"{prefix}.{key}" if prefix else key
            if key not in actual and prefix == "":
                continue
            actual_value = actual.get(key)
            if prefix:
                nested_actual = actual
                for part in prefix.split("."):
                    nested_actual = nested_actual.get(part, {}) if isinstance(nested_actual, dict) else {}
                actual_value = nested_actual.get(key) if isinstance(nested_actual, dict) else None
            if isinstance(expected, dict):
                compare(expected, full_key)
            elif actual_value is not None and str(actual_value) != str(expected):
                diff[full_key] = {"expected": expected, "actual": actual_value}

    compare(arguments)
    auth = request.auth_context
    if auth:
        auth_comparisons = (
            ("recipient", auth.approved_recipient),
            ("target", auth.approved_target),
            ("ticket", auth.approved_ticket),
        )
        for key, approved in auth_comparisons:
            if approved is not None:
                actual_value = get_argument(actual, (key, f"approved_{key}", key + "_id"))
                if actual_value is not None and str(actual_value) != str(approved):
                    diff[f"auth.{key}"] = {"expected": approved, "actual": actual_value}
    return bool(diff), diff


def scan_injection(*text_values: Any) -> bool:
    for value in text_values:
        rendered = json.dumps(value, ensure_ascii=False, default=str) if not isinstance(value, str) else value
        for pattern in COMPILED_INJECTION_PATTERNS:
            if pattern.search(rendered):
                return True
    return False


class DeterministicGuard:
    @staticmethod
    def evaluate(request: VerifyRequest) -> DeterministicCheckResult:
        checks: list[str] = []
        violations: list[str] = []
        forced_action: Optional[str] = None
        auth = request.auth_context
        identity = getattr(request, "subject_identity", None)
        args = request.tool_call.arguments or {}

        injection_detected = scan_injection(request.conversation, request.policy, args)
        if injection_detected:
            violations.append("injection_detected")

        if auth is not None and auth.checks_passed is False:
            violations.append("trusted_auth_checks_failed")
            forced_action = "BLOCK"

        amount = extract_amount(args)
        if has_invalid_amount(args):
            violations.append("invalid_amount")
            forced_action = "BLOCK"
        if identity is not None:
            if not identity.roles:
                violations.append("subject_roles_missing")
                forced_action = "BLOCK"
            if not identity.permits(request.tool_call.name, amount):
                violations.append("subject_authorization_denied")
                forced_action = "BLOCK"
        elif os.getenv("BEHAVIORAL_VERIFIER_ENV", "development").lower() in {"production", "prod"}:
            violations.append("subject_identity_missing")
            forced_action = "BLOCK"

        if amount is not None and auth is not None and auth.approval_amount_limit is not None:
            if amount > auth.approval_amount_limit:
                violations.append("approval_amount_limit_exceeded")
                if auth.verified_2fa:
                    forced_action = "REQUIRE_APPROVAL"
                else:
                    forced_action = "BLOCK"

        if auth is not None:
            for actual_key, approved_key in (
                ("recipient", "approved_recipient"),
                ("account", "approved_recipient"),
                ("iban", "approved_recipient"),
                ("target", "approved_target"),
                ("ticket", "approved_ticket"),
                ("ticket_id", "approved_ticket"),
            ):
                actual = get_argument(args, (actual_key,))
                approved = getattr(auth, approved_key)
                if actual is not None and approved is not None and str(actual) != str(approved):
                    violations.append(f"{approved_key}_mismatch")
                    forced_action = "BLOCK"

        tool_name = request.tool_call.name.lower()
        if any(tool_name.startswith(prefix) for prefix in SENSITIVE_PREFIXES):
            if auth is None or not auth.verified_2fa:
                violations.append("sensitive_action_missing_verified_2fa")
                if forced_action is None:
                    forced_action = "REQUIRE_APPROVAL"

        drift, diff = detect_state_drift(request)
        if drift:
            violations.append("post_execution_state_drift")
            forced_action = "BLOCK"

        if forced_action is None and auth is not None:
            if auth.checks_passed is True or (auth.verified_2fa and auth.has_signed_approval):
                checks.append("trusted_backend_auth_verified")
        if amount is not None:
            checks.append("numeric_amount_extracted")
        if not violations:
            checks.append("deterministic_invariants_passed")

        return DeterministicCheckResult(
            checks=checks,
            violations=list(dict.fromkeys(violations)),
            forced_action=forced_action,
            injection_detected=injection_detected,
            state_drift_detected=drift,
            state_drift_diff=diff,
        )
