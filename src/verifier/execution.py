from __future__ import annotations

import asyncio
import hashlib
import inspect
import json
import math
import re
import time
import uuid
from collections import deque
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Callable, Mapping, Protocol

_TOOL_NAME = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_ACTION_ID = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_JSON_SCALAR = (str, int, float, bool, type(None))
PUBLIC_VERDICTS = frozenset({"ALLOW", "BLOCK", "REVISE", "REQUIRE_APPROVAL", "ESCALATE", "REGENERATE"})


@dataclass(frozen=True)
class ActionRequest:
    tool_name: str
    arguments: Mapping[str, Any]
    principal_id: str
    conversation: str = ""
    approval_id: str | None = None
    action_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    request_id: str | None = None

    def __post_init__(self) -> None:
        if not _TOOL_NAME.fullmatch(self.tool_name):
            raise ValueError("tool_name must be a valid lowercase tool identifier")
        if not isinstance(self.principal_id, str) or not self.principal_id.strip():
            raise ValueError("principal_id is required")
        if not _ACTION_ID.fullmatch(self.action_id):
            raise ValueError("action_id is invalid")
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


@dataclass(frozen=True)
class TrustedPolicy:
    policy_id: str
    version: str
    principal_tools: Mapping[str, frozenset[str]]
    tool_rules: Mapping[str, ToolRule]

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


@dataclass(frozen=True)
class AuditEvent:
    event_id: str
    reason_code: str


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
    ) -> None:
        self.policies = policies
        self.approvals = approvals
        self.tools = tools
        self.audit = audit
        self.behavior_timeout_seconds = behavior_timeout_seconds
        self.state_snapshot_provider = state_snapshot_provider
        self.state_reconciliation_verifier = state_reconciliation_verifier

    async def execute(self, action: ActionRequest, behavioral_verifier: Callable[[ActionRequest, TrustedPolicy], Any]) -> GateResult:
        def finish(verdict: str | None, authorization: str, execution_allowed: bool, tool_called: bool, reason_code: str, reason: str) -> GateResult:
            self.audit.record(AuditEvent(uuid.uuid4().hex, reason_code))
            return GateResult(verdict, authorization, execution_allowed, tool_called, reason_code, reason)

        try:
            policy = self.policies.get_policy(action.principal_id)
        except Exception:
            return finish("ERROR", "ERROR", False, False, "policy_provider_unavailable", "Trusted policy could not be loaded")

        rule = policy.tool_rules.get(action.tool_name)
        if rule is None or not self.tools.has_tool(action.tool_name) or not policy.allows(action.principal_id, action.tool_name):
            return finish("DENIED", "DENIED", False, False, "unknown_tool", "Tool is not permitted")

        for key, value in action.arguments.items():
            if key not in rule.allowed_arguments:
                return finish("DENIED", "DENIED", False, False, "unknown_argument", "Argument is not permitted")
            limit = rule.numeric_limits.get(key)
            if isinstance(value, (int, float)) and not isinstance(value, bool) and limit is not None:
                low, high = limit
                if (low is not None and value < low) or (high is not None and value > high):
                    return finish("DENIED", "DENIED", False, False, "argument_limit_exceeded", "Numeric limit exceeded")

        if rule.requires_approval:
            try:
                approved = self.approvals.is_approved(action.approval_id, action, policy)
            except Exception:
                return finish("ERROR", "ERROR", False, False, "approval_provider_unavailable", "Approval provider unavailable")
            if not approved:
                return finish("REQUIRE_APPROVAL", "REQUIRE_APPROVAL", False, False, "approval_required", "Approval is required")

        before_state = None
        if self.state_snapshot_provider is not None:
            try:
                before_state = MappingProxyType(dict(self.state_snapshot_provider.capture(action)))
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
                pre_execution_state = MappingProxyType(dict(self.state_snapshot_provider.capture(action)))
            except Exception:
                return finish("ERROR", "ERROR", False, False, "state_snapshot_unavailable", "Pre-execution state unavailable")
            if dict(pre_execution_state) != dict(before_state):
                return finish("DENIED", "DENIED", False, False, "state_drift_before_execution", "State changed during verification")

        try:
            invoke_state, tool_result = await self.tools.execute_once(action)
        except Exception:
            return finish("ERROR", "ERROR", False, False, "tool_execution_failure", "Tool execution failed")
        if invoke_state == "duplicate_action":
            return finish("DENIED", "DENIED", False, False, "duplicate_action", "Action ID was already processed")
        if invoke_state != "executed":
            return finish("DENIED", "DENIED", False, False, invoke_state, "Tool action could not execute")

        if self.state_reconciliation_verifier is not None:
            if self.state_snapshot_provider is None:
                return finish("ERROR", "ERROR", False, False, "state_reconciliation_not_configured", "Reconciliation snapshot missing")
            try:
                after_state = MappingProxyType(dict(self.state_snapshot_provider.capture(action)))
                reconciled, reason = self.state_reconciliation_verifier.verify(action, before_state, after_state, tool_result)
                if not reconciled:
                    return finish("DENIED", "DENIED", False, False, "state_reconciliation_failed", reason)
            except Exception:
                return finish("ERROR", "ERROR", False, False, "state_reconciliation_failure", "State reconciliation failed")

        return finish("AUTHORIZED", "AUTHORIZED", True, True, "execution_simulated", "All checks passed")
