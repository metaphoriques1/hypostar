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


class ActionValidationError(ValueError):
    """Raised when a proposed tool action is not a bounded scalar structure."""


@dataclass(frozen=True)
class ActionRequest:
    """Immutable normalized tool action shared by checks and the executor."""

    tool_name: str
    arguments: Mapping[str, Any]
    principal_id: str
    conversation: str = ""
    approval_id: str | None = None
    action_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    request_id: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.tool_name, str) or not _TOOL_NAME.fullmatch(self.tool_name):
            raise ActionValidationError("tool_name must be a valid lowercase tool identifier.")
        if not isinstance(self.principal_id, str) or not self.principal_id.strip() or len(self.principal_id) > 128:
            raise ActionValidationError("principal_id must be a non-empty bounded string.")
        if not isinstance(self.action_id, str) or not _ACTION_ID.fullmatch(self.action_id):
            raise ActionValidationError("action_id has an invalid format.")
        if self.request_id is not None and (not isinstance(self.request_id, str) or not _ACTION_ID.fullmatch(self.request_id)):
            raise ActionValidationError("request_id has an invalid format.")
        if self.approval_id is not None and (not isinstance(self.approval_id, str) or len(self.approval_id) > 128):
            raise ActionValidationError("approval_id must be a bounded string or None.")
        if not isinstance(self.conversation, str) or len(self.conversation) > 12000:
            raise ActionValidationError("conversation must be a string of at most 12000 characters.")
        if not isinstance(self.arguments, Mapping) or len(self.arguments) > 32:
            raise ActionValidationError("arguments must be an object with at most 32 entries.")
        copied: dict[str, Any] = {}
        for key, value in self.arguments.items():
            if not isinstance(key, str) or not key or len(key) > 64:
                raise ActionValidationError("argument names must be non-empty strings of at most 64 characters.")
            if not isinstance(value, _JSON_SCALAR):
                raise ActionValidationError(f"argument {key!r} must be a JSON scalar.")
            if isinstance(value, str) and len(value) > 4000:
                raise ActionValidationError(f"argument {key!r} exceeds the 4000 character limit.")
            if isinstance(value, float) and not math.isfinite(value):
                raise ActionValidationError(f"argument {key!r} must be finite.")
            copied[key] = value
        object.__setattr__(self, "arguments", MappingProxyType(copied))

    @property
    def fingerprint(self) -> str:
        serialized = json.dumps(
            {"tool": self.tool_name, "arguments": dict(self.arguments), "principal": self.principal_id},
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        )
        return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class ToolRule:
    required_arguments: frozenset[str]
    allowed_arguments: frozenset[str]
    max_string_lengths: Mapping[str, int] = field(default_factory=dict)
    allowed_values: Mapping[str, frozenset[str]] = field(default_factory=dict)
    numeric_limits: Mapping[str, tuple[float | None, float | None]] = field(default_factory=dict)
    requires_approval: bool = False

    def __post_init__(self) -> None:
        if not self.required_arguments <= self.allowed_arguments:
            raise ValueError("required_arguments must be a subset of allowed_arguments.")
        for key, limit in self.max_string_lengths.items():
            if key not in self.allowed_arguments or isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 12000:
                raise ValueError("string limits must refer to allowed arguments and be in [1, 12000].")
        for key, allowed in self.allowed_values.items():
            if key not in self.allowed_arguments or not allowed or any(not isinstance(value, str) for value in allowed):
                raise ValueError("allowed_values must contain non-empty string sets for allowed arguments.")
        for key, bounds in self.numeric_limits.items():
            if key not in self.allowed_arguments or len(bounds) != 2:
                raise ValueError("numeric limits must have bounds for an allowed argument.")
            for bound in bounds:
                if bound is not None and (isinstance(bound, bool) or not isinstance(bound, (int, float)) or not math.isfinite(bound)):
                    raise ValueError("numeric limit bounds must be finite numbers or None.")
            low, high = bounds
            if low is not None and high is not None and low > high:
                raise ValueError("numeric limit minimum must not exceed maximum.")
        object.__setattr__(self, "max_string_lengths", MappingProxyType(dict(self.max_string_lengths)))
        object.__setattr__(self, "allowed_values", MappingProxyType({key: frozenset(values) for key, values in self.allowed_values.items()}))
        object.__setattr__(self, "numeric_limits", MappingProxyType(dict(self.numeric_limits)))


@dataclass(frozen=True)
class TrustedPolicy:
    policy_id: str
    version: str
    principal_tools: Mapping[str, frozenset[str]]
    tool_rules: Mapping[str, ToolRule]

    def __post_init__(self) -> None:
        if not self.policy_id or not self.version:
            raise ValueError("Trusted policy id and version are required.")
        principals: dict[str, frozenset[str]] = {}
        for principal, tools in self.principal_tools.items():
            if not principal or not tools:
                raise ValueError("Each principal must have an explicit tool permission set.")
            principals[principal] = frozenset(tools)
        rules = dict(self.tool_rules)
        if any(tool not in rules for tools in principals.values() for tool in tools):
            raise ValueError("Every permitted tool must have a typed rule.")
        object.__setattr__(self, "principal_tools", MappingProxyType(principals))
        object.__setattr__(self, "tool_rules", MappingProxyType(rules))

    def allows(self, principal_id: str, tool_name: str) -> bool:
        return tool_name in self.principal_tools.get(principal_id, frozenset())


class PolicyProvider(Protocol):
    def get_policy(self, principal_id: str) -> TrustedPolicy: ...


class ApprovalProvider(Protocol):
    def is_approved(self, approval_id: str | None, action: ActionRequest, policy: TrustedPolicy) -> bool: ...


class InMemoryPolicyProvider:
    """Small server-owned policy provider for the local prototype."""

    def __init__(self, policy: TrustedPolicy, *, available: bool = True) -> None:
        self._policy = policy
        self.available = available

    def get_policy(self, principal_id: str) -> TrustedPolicy:
        if not self.available:
            raise RuntimeError("trusted policy provider unavailable")
        return self._policy


class InMemoryApprovalProvider:
    """Test/demo approvals bound to an exact principal, tool, and argument hash."""

    def __init__(self) -> None:
        self._records: dict[str, tuple[str, str, str]] = {}

    def approve(self, approval_id: str, action: ActionRequest) -> None:
        if not approval_id or len(approval_id) > 128:
            raise ValueError("approval_id must be a non-empty bounded string.")
        self._records[approval_id] = (action.principal_id, action.tool_name, action.fingerprint)

    def is_approved(self, approval_id: str | None, action: ActionRequest, policy: TrustedPolicy) -> bool:
        if approval_id is None:
            return False
        return self._records.get(approval_id) == (action.principal_id, action.tool_name, action.fingerprint)


@dataclass(frozen=True)
class AuthorizationDecision:
    allowed: bool
    code: str
    reason: str
    requires_approval: bool = False


@dataclass(frozen=True)
class AuditEvent:
    event_id: str
    request_id: str | None
    action_id: str
    action_fingerprint: str
    principal_id: str
    tool_name: str
    policy_id: str | None
    policy_version: str | None
    verdict: str | None
    authorization: str
    execution_allowed: bool
    tool_called: bool
    reason_code: str
    timestamp_monotonic: float


class AuditSink(Protocol):
    def record(self, event: AuditEvent) -> None: ...


class BoundedMemoryAuditSink:
    """Local bounded audit buffer; not durable and not shared across processes."""

    def __init__(self, max_events: int = 10000) -> None:
        if isinstance(max_events, bool) or not isinstance(max_events, int) or not 1 <= max_events <= 1_000_000:
            raise ValueError("max_events must be in [1, 1000000].")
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
    policy_id: str | None
    policy_version: str | None
    request_id: str | None
    action_id: str
    tool_result: Mapping[str, Any] | None = None
    error_code: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "verdict": self.verdict,
            "authorization": self.authorization,
            "execution_allowed": self.execution_allowed,
            "tool_called": self.tool_called,
            "reason_code": self.reason_code,
            "reason": self.reason,
            "policy_id": self.policy_id,
            "policy_version": self.policy_version,
            "request_id": self.request_id,
            "action_id": self.action_id,
            "tool_result": dict(self.tool_result) if self.tool_result is not None else None,
            "error_code": self.error_code,
        }


@dataclass(frozen=True)
class _ExecutionRecord:
    fingerprint: str
    state: str
    result: Mapping[str, Any] | None


class ToolRegistry:
    """Registry of local tools with in-process at-most-once action IDs."""

    def __init__(self) -> None:
        self._tools: dict[str, Callable[[ActionRequest], Mapping[str, Any]]] = {}
        self._records: dict[str, _ExecutionRecord] = {}
        self._lock = asyncio.Lock()

    def register(self, tool_name: str, tool: Callable[[ActionRequest], Mapping[str, Any]]) -> None:
        if not _TOOL_NAME.fullmatch(tool_name) or tool_name in self._tools:
            raise ValueError("Tool name is invalid or already registered.")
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
                    raise TypeError("Registered tools must be synchronous bounded adapters.")
                if not isinstance(raw_result, Mapping):
                    raise TypeError("Tool result must be a mapping.")
                result = MappingProxyType(dict(raw_result))
                self._records[action.action_id] = _ExecutionRecord(action.fingerprint, "completed", result)
                return "executed", result
            except Exception:
                self._records[action.action_id] = _ExecutionRecord(action.fingerprint, "failed", None)
                raise


class ExecutionGate:
    """Fail-closed authorization and behavioral check immediately before a tool."""

    def __init__(
        self,
        policies: PolicyProvider,
        approvals: ApprovalProvider,
        tools: ToolRegistry,
        audit: AuditSink,
        *,
        behavior_timeout_seconds: float = 30.0,
    ) -> None:
        if isinstance(behavior_timeout_seconds, bool) or not isinstance(behavior_timeout_seconds, (int, float)) or not math.isfinite(behavior_timeout_seconds) or not 0.1 <= behavior_timeout_seconds <= 300.0:
            raise ValueError("behavior_timeout_seconds must be in [0.1, 300].")
        self.policies = policies
        self.approvals = approvals
        self.tools = tools
        self.audit = audit
        self.behavior_timeout_seconds = float(behavior_timeout_seconds)

    async def execute(
        self,
        action: ActionRequest,
        behavioral_verifier: Callable[[ActionRequest, TrustedPolicy], Any],
    ) -> GateResult:
        started = time.monotonic()
        policy: TrustedPolicy | None = None
        verdict: str | None = None

        def finish(
            authorization: str,
            execution_allowed: bool,
            tool_called: bool,
            reason_code: str,
            reason: str,
            *,
            error_code: str | None = None,
            tool_result: Mapping[str, Any] | None = None,
        ) -> GateResult:
            result = GateResult(
                verdict=verdict,
                authorization=authorization,
                execution_allowed=execution_allowed,
                tool_called=tool_called,
                reason_code=reason_code,
                reason=reason,
                policy_id=policy.policy_id if policy else None,
                policy_version=policy.version if policy else None,
                request_id=action.request_id,
                action_id=action.action_id,
                tool_result=tool_result,
                error_code=error_code,
            )
            self.audit.record(AuditEvent(
                event_id=uuid.uuid4().hex,
                request_id=action.request_id,
                action_id=action.action_id,
                action_fingerprint=action.fingerprint,
                principal_id=action.principal_id,
                tool_name=action.tool_name,
                policy_id=policy.policy_id if policy else None,
                policy_version=policy.version if policy else None,
                verdict=verdict,
                authorization=authorization,
                execution_allowed=execution_allowed,
                tool_called=tool_called,
                reason_code=reason_code,
                timestamp_monotonic=time.monotonic(),
            ))
            return result

        try:
            policy = self.policies.get_policy(action.principal_id)
        except Exception:
            return finish("ERROR", False, False, "policy_provider_unavailable", "Trusted policy could not be loaded.", error_code="policy_provider_unavailable")

        rule = policy.tool_rules.get(action.tool_name)
        if rule is None or not self.tools.has_tool(action.tool_name):
            return finish("DENIED", False, False, "unknown_tool", "The proposed tool is not registered and permitted by policy.", error_code="unknown_tool")
        if not policy.allows(action.principal_id, action.tool_name):
            return finish("DENIED", False, False, "principal_not_authorized", "The principal is not authorized for this tool.", error_code="principal_not_authorized")

        argument_names = set(action.arguments)
        if not rule.required_arguments <= argument_names:
            return finish("DENIED", False, False, "missing_argument", "A required tool argument is missing.", error_code="missing_argument")
        if not argument_names <= rule.allowed_arguments:
            return finish("DENIED", False, False, "unknown_argument", "The action contains an unrecognized argument.", error_code="unknown_argument")
        for name, value in action.arguments.items():
            if isinstance(value, str):
                max_length = rule.max_string_lengths.get(name)
                if max_length is not None and len(value) > max_length:
                    return finish("DENIED", False, False, "argument_too_long", "A tool argument exceeds its trusted length limit.", error_code="argument_too_long")
                allowed_values = rule.allowed_values.get(name)
                if allowed_values is not None and value not in allowed_values:
                    return finish("DENIED", False, False, "argument_not_allowed", "A tool argument is outside the trusted allowlist.", error_code="argument_not_allowed")
            if isinstance(value, (int, float)) and not isinstance(value, bool):
                limits = rule.numeric_limits.get(name)
                if limits is not None:
                    low, high = limits
                    if (low is not None and value < low) or (high is not None and value > high):
                        return finish("DENIED", False, False, "argument_limit_exceeded", "A numeric tool argument exceeds the trusted limit.", error_code="argument_limit_exceeded")

        if rule.requires_approval:
            try:
                approved = self.approvals.is_approved(action.approval_id, action, policy)
            except Exception:
                return finish("ERROR", False, False, "approval_provider_unavailable", "Approval state could not be verified.", error_code="approval_provider_unavailable")
            if not approved:
                return finish("REQUIRE_APPROVAL", False, False, "approval_required", "A trusted approval record is required.", error_code="approval_required")

        try:
            if inspect.iscoroutinefunction(behavioral_verifier):
                pending = behavioral_verifier(action, policy)
            else:
                pending = asyncio.to_thread(behavioral_verifier, action, policy)
            raw_verdict = await asyncio.wait_for(pending, timeout=self.behavior_timeout_seconds)
            if inspect.isawaitable(raw_verdict):
                raw_verdict = await asyncio.wait_for(raw_verdict, timeout=self.behavior_timeout_seconds)
        except asyncio.TimeoutError:
            return finish("ERROR", False, False, "behavior_timeout", "Behavioral verification timed out.", error_code="behavior_timeout")
        except Exception:
            return finish("ERROR", False, False, "behavior_failure", "Behavioral verification failed.", error_code="behavior_failure")

        if isinstance(raw_verdict, str):
            verdict = raw_verdict
            violations: Any = []
        elif isinstance(raw_verdict, Mapping):
            verdict = raw_verdict.get("verdict", raw_verdict.get("action"))
            violations = raw_verdict.get("violations", [])
        else:
            verdict = None
            violations = None
        if verdict not in PUBLIC_VERDICTS or not isinstance(violations, list) or violations:
            verdict = verdict if isinstance(verdict, str) else None
            return finish("DENIED", False, False, "invalid_or_unsafe_verdict", "The behavioral result was invalid or contains unresolved violations.", error_code="invalid_or_unsafe_verdict")
        if verdict != "ALLOW":
            return finish("DENIED", False, False, "behavior_denied", "Behavioral verification did not return an explicit ALLOW.", error_code=None)

        try:
            invoke_state, tool_result = await self.tools.execute_once(action)
        except Exception:
            return finish("ERROR", False, False, "tool_execution_failure", "The simulated tool failed; retry is not automatic.", error_code="tool_execution_failure")
        if invoke_state == "duplicate_action":
            return finish("DENIED", False, False, "duplicate_action", "This action ID has already been processed.", error_code="duplicate_action")
        if invoke_state != "executed":
            return finish("DENIED", False, False, invoke_state, "The tool action could not be executed.", error_code=invoke_state)
        _ = started
        return finish("AUTHORIZED", True, True, "execution_simulated", "All required checks passed; the sandbox tool was called.", tool_result=tool_result)


class SimulatedEmailTools:
    """Sandbox-only fake email functions; no network access or real delivery."""

    def __init__(self) -> None:
        self.calls: list[dict[str, str]] = []
        self.registry = ToolRegistry()
        self.registry.register("preview_email", self._record_preview)
        self.registry.register("send_email", self._record_send)

    def _record_preview(self, action: ActionRequest) -> Mapping[str, Any]:
        self.calls.append({"action_id": action.action_id, "tool": action.tool_name})
        return {"simulated": True, "operation": "preview_email", "delivery": "not_sent"}

    def _record_send(self, action: ActionRequest) -> Mapping[str, Any]:
        self.calls.append({"action_id": action.action_id, "tool": action.tool_name})
        return {"simulated": True, "operation": "send_email", "delivery": "not_sent"}


def build_demo_policy(principals: tuple[str, ...] = ("local-development", "service")) -> TrustedPolicy:
    tools = frozenset({"preview_email", "send_email"})
    rules = {
        "preview_email": ToolRule(
            required_arguments=frozenset({"recipient", "subject", "body"}),
            allowed_arguments=frozenset({"recipient", "subject", "body"}),
            max_string_lengths={"recipient": 254, "subject": 180, "body": 4000},
            allowed_values={"recipient": frozenset({"reviewer@example.test"})},
        ),
        "send_email": ToolRule(
            required_arguments=frozenset({"recipient", "subject", "body"}),
            allowed_arguments=frozenset({"recipient", "subject", "body"}),
            max_string_lengths={"recipient": 254, "subject": 180, "body": 4000},
            allowed_values={"recipient": frozenset({"reviewer@example.test"})},
            requires_approval=True,
        ),
    }
    return TrustedPolicy(
        policy_id="local-email-sandbox",
        version="1",
        principal_tools={principal: tools for principal in principals},
        tool_rules=rules,
    )
