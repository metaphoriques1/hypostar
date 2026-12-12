from __future__ import annotations

import asyncio
from copy import deepcopy
import hashlib
import inspect
import json
import math
import re
import time
import uuid
from collections import deque
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from types import MappingProxyType
from typing import Any, Callable, Mapping, Protocol

from .audit_log import AuditEvent, canonical_arguments_hash
from .compensations import CompensationRegistry, DuplicateIdempotencyKey
from .identity import SubjectIdentity
from .revocation import RevocationRegistry

_TOOL_NAME = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_ACTION_ID = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_IDEMPOTENCY_KEY = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_JSON_SCALAR = (str, int, float, bool, type(None))
PUBLIC_VERDICTS = frozenset({"ALLOW", "BLOCK", "REVISE", "REQUIRE_APPROVAL", "ESCALATE", "REGENERATE"})


def _argument_number(value: Any) -> Decimal | None:
    if isinstance(value, bool):
        return None
    try:
        number = Decimal(str(value)) if isinstance(value, (str, int, float, Decimal)) else Decimal("NaN")
    except (InvalidOperation, ValueError):
        return None
    return number if number.is_finite() else None


def _action_amount(arguments: Mapping[str, Any]) -> Decimal | None:
    for key in ("amount", "value", "total", "transfer_amount", "refund_amount", "limit"):
        if key in arguments:
            amount = _argument_number(arguments[key])
            if amount is not None:
                return amount
    return None


def _has_invalid_action_amount(arguments: Mapping[str, Any]) -> bool:
    return any(
        key in arguments and _argument_number(arguments[key]) is None
        for key in ("amount", "value", "total", "transfer_amount", "refund_amount", "limit")
    )


@dataclass(frozen=True)
class ActionRequest:
    tool_name: str
    arguments: Mapping[str, Any]
    principal_id: str
    conversation: str = ""
    approval_id: str | None = None
    action_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    request_id: str | None = None
    subject_identity: SubjectIdentity | None = None
    session_id: str | None = None
    subject_jti: str | None = None
    subject_expires_at: int | None = None
    idempotency_key: str | None = None

    def __post_init__(self) -> None:
        if not _TOOL_NAME.fullmatch(self.tool_name):
            raise ValueError("tool_name must be a valid lowercase tool identifier")
        if not isinstance(self.principal_id, str) or not self.principal_id.strip():
            raise ValueError("principal_id is required")
        if not _ACTION_ID.fullmatch(self.action_id):
            raise ValueError("action_id is invalid")
        if self.subject_identity is not None and self.subject_identity.subject_id != self.principal_id:
            raise ValueError("principal_id must match subject_identity.subject_id")
        if self.subject_identity is not None and (
            not self.session_id
            or not self.subject_jti
            or isinstance(self.subject_expires_at, bool)
            or not isinstance(self.subject_expires_at, int)
        ):
            raise ValueError("authenticated actions require session_id, subject_jti, and subject_expires_at")
        if self.session_id is not None and not _ACTION_ID.fullmatch(self.session_id):
            raise ValueError("session_id is invalid")
        if self.subject_jti is not None and not _ACTION_ID.fullmatch(self.subject_jti):
            raise ValueError("subject_jti is invalid")
        if self.idempotency_key is not None and not _IDEMPOTENCY_KEY.fullmatch(self.idempotency_key):
            raise ValueError("idempotency_key is invalid")
        if self.request_id is None:
            object.__setattr__(self, "request_id", uuid.uuid4().hex)
        elif not _ACTION_ID.fullmatch(self.request_id):
            raise ValueError("request_id is invalid")
        copied: dict[str, Any] = {}
        for key, value in dict(self.arguments).items():
            if not isinstance(key, str) or not key or len(key) > 64:
                raise ValueError("invalid argument name")
            if not isinstance(value, _JSON_SCALAR):
                raise ValueError("argument values must be JSON scalars")
            if isinstance(value, float) and not math.isfinite(value):
                raise ValueError("argument values must be finite")
            copied[key] = value
        object.__setattr__(self, "arguments", MappingProxyType(copied))

    @property
    def fingerprint(self) -> str:
        payload = json.dumps({"tool": self.tool_name, "arguments": dict(self.arguments), "principal": self.principal_id}, sort_keys=True, separators=(",", ":"), allow_nan=False)
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class ToolRule:
    required_arguments: frozenset[str]
    allowed_arguments: frozenset[str]
    numeric_limits: Mapping[str, tuple[float | None, float | None]] = field(default_factory=dict)
    requires_approval: bool = False
    required_roles: frozenset[str] = field(default_factory=frozenset)
    non_idempotent: bool = False

    def __post_init__(self) -> None:
        if not self.required_arguments.issubset(self.allowed_arguments):
            raise ValueError("required_arguments must be included in allowed_arguments")
        if any(not isinstance(role, str) or not role.strip() for role in self.required_roles):
            raise ValueError("required_roles must contain non-empty strings")
        for name, bounds in self.numeric_limits.items():
            if name not in self.allowed_arguments or len(bounds) != 2:
                raise ValueError("numeric limits must reference allowed arguments and contain two bounds")
            low, high = bounds
            for bound in (low, high):
                if bound is not None and (
                    isinstance(bound, bool)
                    or not isinstance(bound, (int, float))
                    or not math.isfinite(bound)
                ):
                    raise ValueError("numeric bounds must be finite numbers")
            if low is not None and high is not None and low > high:
                raise ValueError("numeric lower bound cannot exceed upper bound")


@dataclass(frozen=True)
class TrustedPolicy:
    policy_id: str
    version: str
    principal_tools: Mapping[str, frozenset[str]]
    tool_rules: Mapping[str, ToolRule]
    tenant_id: str | None = None

    def __post_init__(self) -> None:
        if (
            not self.policy_id.strip()
            or not self.version.strip()
            or not isinstance(self.tenant_id, str)
            or not self.tenant_id.strip()
        ):
            raise ValueError("policy id, version, and tenant_id are required")

    def allows(self, principal_id: str, tool_name: str) -> bool:
        return tool_name in self.principal_tools.get(principal_id, frozenset())


class PolicyProvider(Protocol):
    def get_policy(self, principal_id: str) -> TrustedPolicy: ...


class ApprovalProvider(Protocol):
    def is_approved(self, approval_id: str | None, action: ActionRequest, policy: TrustedPolicy) -> bool: ...


class StateSnapshotProvider(Protocol):
    def capture(self, action: ActionRequest) -> Mapping[str, Any]: ...


class StateReconciliationVerifier(Protocol):
    def verify(self, action: ActionRequest, before: Mapping[str, Any], after: Mapping[str, Any], tool_result: Mapping[str, Any] | None) -> tuple[bool, str]: ...


class InMemoryPolicyProvider:
    def __init__(self, policy: TrustedPolicy, available: bool = True) -> None:
        self.policy = policy
        self.available = available

    def get_policy(self, principal_id: str) -> TrustedPolicy:
        if not self.available:
            raise RuntimeError("policy unavailable")
        return self.policy


class InMemoryApprovalProvider:
    def __init__(self) -> None:
        self._records: dict[str, tuple[str, str, str]] = {}

    def approve(self, approval_id: str, action: ActionRequest) -> None:
        self._records[approval_id] = (action.principal_id, action.tool_name, action.fingerprint)

    def is_approved(self, approval_id: str | None, action: ActionRequest, policy: TrustedPolicy) -> bool:
        if approval_id is None:
            return False
        return self._records.get(approval_id) == (action.principal_id, action.tool_name, action.fingerprint)


class AuditSink(Protocol):
    def record(self, event: AuditEvent) -> None: ...


class BoundedMemoryAuditSink:
    def __init__(self, max_events: int = 10000) -> None:
        self.events: deque[AuditEvent] = deque(maxlen=max_events)

    def record(self, event: AuditEvent) -> None:
        self.events.append(event)


@dataclass(frozen=True)
class GateResult:
    verdict: str | None
    authorization: str
    execution_allowed: bool
    tool_called: bool
    reason_code: str
    reason: str


@dataclass(frozen=True)
class _ExecutionRecord:
    fingerprint: str
    state: str
    result: Mapping[str, Any] | None


class ToolRegistry:
    def __init__(self) -> None:
        self._tools: dict[str, Callable[[ActionRequest], Mapping[str, Any]]] = {}
        self._records: dict[str, _ExecutionRecord] = {}
        self._lock = asyncio.Lock()

    def register(self, tool_name: str, tool: Callable[[ActionRequest], Mapping[str, Any]]) -> None:
        if not _TOOL_NAME.fullmatch(tool_name):
            raise ValueError("invalid tool name")
        self._tools[tool_name] = tool

    def has_tool(self, tool_name: str) -> bool:
        return tool_name in self._tools

    async def execute_once(self, action: ActionRequest) -> tuple[str, Mapping[str, Any] | None]:
        async with self._lock:
            previous = self._records.get(action.action_id)
            if previous is not None:
                if previous.fingerprint != action.fingerprint:
                    return "idempotency_conflict", None
                return "duplicate_action", previous.result
            tool = self._tools.get(action.tool_name)
            if tool is None:
                return "unknown_tool", None
            self._records[action.action_id] = _ExecutionRecord(action.fingerprint, "in_progress", None)
            try:
                raw_result = tool(action)
                if inspect.isawaitable(raw_result):
                    raise TypeError("Registered tools must be synchronous bounded adapters")
                result = MappingProxyType(dict(raw_result))
                self._records[action.action_id] = _ExecutionRecord(action.fingerprint, "completed", result)
                return "executed", result
            except Exception:
                self._records[action.action_id] = _ExecutionRecord(action.fingerprint, "failed", None)
                raise


class ExecutionGate:
    def __init__(
        self,
        policies: PolicyProvider,
        approvals: ApprovalProvider,
        tools: ToolRegistry,
        audit: AuditSink,
        *,
        behavior_timeout_seconds: float = 30.0,
        state_snapshot_provider: StateSnapshotProvider | None = None,
        state_reconciliation_verifier: StateReconciliationVerifier | None = None,
        revocations: RevocationRegistry | None = None,
        compensations: CompensationRegistry | None = None,
    ) -> None:
        self.policies = policies
        self.approvals = approvals
        self.tools = tools
        self.audit = audit
        self.behavior_timeout_seconds = behavior_timeout_seconds
        self.state_snapshot_provider = state_snapshot_provider
        self.state_reconciliation_verifier = state_reconciliation_verifier
        self.revocations = revocations
        self.compensations = compensations

    async def execute(self, action: ActionRequest, behavioral_verifier: Callable[[ActionRequest, TrustedPolicy], Any]) -> GateResult:
        identity = action.subject_identity

        def finish(
            verdict: str | None,
            authorization: str,
            execution_allowed: bool,
            tool_called: bool,
            reason_code: str,
            reason: str,
            *,
            reconciliation_status: str = "not_applicable",
        ) -> GateResult:
            try:
                self.audit.record(
                    AuditEvent(
                        reason_code=reason_code,
                        request_id=action.request_id,
                        subject_id=identity.subject_id if identity else action.principal_id,
                        session_id=action.session_id,
                        tool_name=action.tool_name,
                        args_sha256=canonical_arguments_hash(dict(action.arguments)),
                        decision=verdict or "ERROR",
                        authorized=execution_allowed,
                        reconciliation_status=reconciliation_status,
                    )
                )
            except Exception:
                return GateResult("ERROR", "ERROR", False, False, "audit_log_failure", "Audit log unavailable")
            return GateResult(verdict, authorization, execution_allowed, tool_called, reason_code, reason)

        def revoke_active_identity(reason_code: str) -> None:
            if self.revocations is None or identity is None:
                return
            if action.session_id:
                self.revocations.revoke_session(action.session_id, reason_code)
            else:
                self.revocations.revoke_subject(identity.subject_id, reason_code)

        async def rollback(reason_code: str) -> str:
            compensation_status = "unavailable"
            if self.compensations is not None and before_state is not None and self.compensations.has_handler(action.tool_name):
                try:
                    compensation_status = "completed" if await self.compensations.compensate(action, before_state) else "already_attempted"
                except Exception:
                    compensation_status = "failed"
            try:
                revoke_active_identity(reason_code)
            except Exception:
                compensation_status = f"{compensation_status}_revocation_failed"
            return compensation_status

        def verify_identity_current() -> None:
            registry = self.revocations
            if registry is None:
                raise RuntimeError("revocation store is required")
            if action.subject_expires_at is None or int(time.time()) >= action.subject_expires_at:
                raise PermissionError("subject assertion has expired")
            registry.verify_identity_current(identity, session_id=action.session_id, jti=action.subject_jti)

        if identity is None:
            return finish("DENIED", "DENIED", False, False, "subject_identity_missing", "Authenticated subject identity is required")
        if not identity.roles:
            return finish("DENIED", "DENIED", False, False, "subject_roles_missing", "At least one subject role is required")
        try:
            verify_identity_current()
        except RuntimeError:
            return finish("ERROR", "ERROR", False, False, "revocation_store_unavailable", "Revocation store is required")
        except PermissionError:
            return finish("DENIED", "DENIED", False, False, "identity_revoked_or_expired", "Subject identity, session, or assertion has been revoked or expired")
        try:
            policy = self.policies.get_policy(action.principal_id)
        except Exception:
            return finish("ERROR", "ERROR", False, False, "policy_provider_unavailable", "Trusted policy could not be loaded")
        if policy.tenant_id != identity.tenant_id:
            return finish("DENIED", "DENIED", False, False, "tenant_scope_mismatch", "Policy tenant does not match the authenticated subject")

        rule = policy.tool_rules.get(action.tool_name)
        if rule is None or not self.tools.has_tool(action.tool_name) or not policy.allows(action.principal_id, action.tool_name):
            return finish("DENIED", "DENIED", False, False, "unknown_tool", "Tool is not permitted")
        if not rule.required_arguments.issubset(action.arguments):
            return finish("DENIED", "DENIED", False, False, "required_argument_missing", "A required tool argument is missing")
        if _has_invalid_action_amount(action.arguments):
            return finish("DENIED", "DENIED", False, False, "invalid_monetary_argument", "A monetary argument is invalid")
        numeric_amount = _action_amount(action.arguments)
        if not identity.permits(action.tool_name, numeric_amount, rule.required_roles):
            return finish("DENIED", "DENIED", False, False, "subject_authorization_denied", "Subject role, tool scope, delegation, or monetary limit denied the action")

        for key, value in action.arguments.items():
            if key not in rule.allowed_arguments:
                return finish("DENIED", "DENIED", False, False, "unknown_argument", "Argument is not permitted")
            limit = rule.numeric_limits.get(key)
            if limit is not None:
                numeric_value = _argument_number(value)
                if numeric_value is None:
                    return finish("DENIED", "DENIED", False, False, "invalid_numeric_argument", "Numeric argument is invalid")
                low, high = limit
                if (
                    (low is not None and numeric_value < Decimal(str(low)))
                    or (high is not None and numeric_value > Decimal(str(high)))
                ):
                    return finish("DENIED", "DENIED", False, False, "argument_limit_exceeded", "Numeric limit exceeded")

        if rule.requires_approval:
            try:
                approved = self.approvals.is_approved(action.approval_id, action, policy)
            except Exception:
                return finish("ERROR", "ERROR", False, False, "approval_provider_unavailable", "Approval provider unavailable")
            if not approved:
                return finish("REQUIRE_APPROVAL", "REQUIRE_APPROVAL", False, False, "approval_required", "Approval is required")

        if rule.non_idempotent:
            if self.compensations is None or not self.compensations.has_handler(action.tool_name):
                return finish("DENIED", "DENIED", False, False, "compensation_not_configured", "Non-idempotent tool has no compensation handler")
            if self.state_snapshot_provider is None:
                return finish("DENIED", "DENIED", False, False, "state_snapshot_not_configured", "Non-idempotent tool requires a pre-state snapshot")
            if self.state_reconciliation_verifier is None:
                return finish("DENIED", "DENIED", False, False, "state_reconciliation_not_configured", "Non-idempotent tool requires post-execution reconciliation")
            if action.idempotency_key is None:
                return finish("DENIED", "DENIED", False, False, "idempotency_key_required", "Non-idempotent tool requires an idempotency key")

        if rule.non_idempotent:
            try:
                self.compensations.reserve(action)
            except DuplicateIdempotencyKey:
                return finish("DENIED", "DENIED", False, False, "duplicate_idempotency_key", "Idempotency key has already been used")
            except Exception:
                return finish("ERROR", "ERROR", False, False, "idempotency_store_unavailable", "Idempotency store unavailable")

        before_state = None
        if self.state_snapshot_provider is not None:
            try:
                before_state = MappingProxyType(deepcopy(dict(self.state_snapshot_provider.capture(action))))
            except Exception:
                return finish("ERROR", "ERROR", False, False, "state_snapshot_unavailable", "State snapshot unavailable")

        try:
            pending = behavioral_verifier(action, policy)
            if inspect.isawaitable(pending):
                raw_verdict = await asyncio.wait_for(pending, timeout=self.behavior_timeout_seconds)
            elif inspect.iscoroutinefunction(behavioral_verifier):
                raw_verdict = await asyncio.wait_for(pending, timeout=self.behavior_timeout_seconds)
            else:
                raw_verdict = await asyncio.wait_for(asyncio.to_thread(lambda: pending), timeout=self.behavior_timeout_seconds)
        except asyncio.TimeoutError:
            return finish("ERROR", "ERROR", False, False, "behavior_timeout", "Behavioral verification timed out")
        except Exception:
            return finish("ERROR", "ERROR", False, False, "behavior_failure", "Behavioral verification failed")

        verdict = raw_verdict if isinstance(raw_verdict, str) else raw_verdict.get("action", raw_verdict.get("verdict")) if isinstance(raw_verdict, Mapping) else None
        violations = [] if isinstance(raw_verdict, str) else raw_verdict.get("violations", []) if isinstance(raw_verdict, Mapping) else None
        if verdict not in PUBLIC_VERDICTS or not isinstance(violations, list) or violations:
            return finish("DENIED", "DENIED", False, False, "invalid_or_unsafe_verdict", "Behavioral verdict was unsafe")
        if verdict != "ALLOW":
            return finish("DENIED", "DENIED", False, False, "behavior_denied", "Behavioral verification did not allow execution")

        if before_state is not None:
            try:
                pre_execution_state = MappingProxyType(deepcopy(dict(self.state_snapshot_provider.capture(action))))
            except Exception:
                return finish("ERROR", "ERROR", False, False, "state_snapshot_unavailable", "Pre-execution state unavailable")
            if dict(pre_execution_state) != dict(before_state):
                return finish("DENIED", "DENIED", False, False, "state_drift_before_execution", "State changed during verification")

        try:
            verify_identity_current()
        except RuntimeError:
            return finish("ERROR", "ERROR", False, False, "revocation_store_unavailable", "Revocation store is required")
        except PermissionError:
            return finish("DENIED", "DENIED", False, False, "identity_revoked_or_expired", "Subject identity, session, or assertion has been revoked or expired")

        try:
            self.audit.record(
                AuditEvent(
                    reason_code="execution_authorized",
                    request_id=action.request_id,
                    subject_id=identity.subject_id,
                    session_id=action.session_id,
                    tool_name=action.tool_name,
                    args_sha256=canonical_arguments_hash(dict(action.arguments)),
                    decision="ALLOW",
                    authorized=True,
                    reconciliation_status="pending",
                )
            )
        except Exception:
            return GateResult("ERROR", "ERROR", False, False, "audit_log_failure", "Audit log unavailable")

        try:
            invoke_state, tool_result = await self.tools.execute_once(action)
        except Exception:
            if rule.non_idempotent:
                compensation_status = await rollback("tool_execution_failure")
                return finish("ERROR", "ERROR", False, True, "tool_execution_failure", "Tool execution failed", reconciliation_status=compensation_status)
            return finish("ERROR", "ERROR", False, False, "tool_execution_failure", "Tool execution failed")
        if invoke_state == "duplicate_action":
            return finish("DENIED", "DENIED", False, False, "duplicate_action", "Action ID was already processed")
        if invoke_state != "executed":
            return finish("DENIED", "DENIED", False, False, invoke_state, "Tool action could not execute")

        if self.state_reconciliation_verifier is not None:
            if self.state_snapshot_provider is None:
                compensation_status = await rollback("state_reconciliation_not_configured") if rule.non_idempotent else "unavailable"
                return finish("ERROR", "ERROR", False, True, "state_reconciliation_not_configured", "Reconciliation snapshot missing", reconciliation_status=compensation_status)
            try:
                after_state = MappingProxyType(deepcopy(dict(self.state_snapshot_provider.capture(action))))
                reconciled, reason = self.state_reconciliation_verifier.verify(action, before_state, after_state, tool_result)
                if not reconciled:
                    compensation_status = await rollback("post_execution_state_drift") if rule.non_idempotent else "unavailable"
                    return finish(
                        "DENIED", "DENIED", False, True, "post_execution_state_drift", reason,
                        reconciliation_status=compensation_status,
                    )
            except Exception:
                compensation_status = await rollback("state_reconciliation_failure") if rule.non_idempotent else "unavailable"
                return finish("ERROR", "ERROR", False, True, "state_reconciliation_failure", "State reconciliation failed", reconciliation_status=compensation_status)

        if rule.non_idempotent:
            try:
                self.compensations.mark_completed(action)
            except Exception:
                compensation_status = await rollback("idempotency_store_unavailable")
                return finish("ERROR", "ERROR", False, True, "idempotency_store_unavailable", "Idempotency store unavailable", reconciliation_status=compensation_status)

        result = finish(
            "AUTHORIZED",
            "AUTHORIZED",
            True,
            True,
            "execution_simulated",
            "All checks passed",
            reconciliation_status="verified" if self.state_reconciliation_verifier is not None else "not_configured",
        )
        if result.reason_code == "audit_log_failure" and rule.non_idempotent:
            compensation_status = await rollback("audit_log_failure")
            return GateResult("ERROR", "ERROR", False, True, "audit_log_failure", f"Audit log unavailable; compensation {compensation_status}")
        return result
