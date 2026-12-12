from __future__ import annotations

import inspect
import time
from dataclasses import dataclass, replace
from types import MappingProxyType
from typing import Any, Mapping, Protocol

from .audit_log import AuditEvent
from .authorization import (
    AuthorizationError,
    Ed25519Keyring,
    SignedAuthorizationGrant,
    SignedDecisionToken,
    canonical_action_hash,
)
from .authorization_store import OneUseStore
from .identity import SubjectAssertionError, SubjectIdentity, verify_subject_assertion
from .policy_models import PolicyDocument
from .policy_store import SQLitePolicyRegistry
from .reconciliation import (
    IncidentSink,
    ReconciliationResult,
    ReconciliationStatus,
    StateRead,
    StateReader,
    reconcile_state,
)
from .revocation import RevocationRegistry
from .tool_registry import ToolPolicyRegistry


class AuthorizedToolExecutor(Protocol):
    async def execute(self, tool_name: str, arguments: Mapping[str, Any]) -> Mapping[str, Any]: ...


class AuditRecorder(Protocol):
    def record(self, event: AuditEvent) -> Any: ...


class CompensationExecutor(Protocol):
    async def compensate(
        self,
        request: "ExecutionRequest",
        before: StateRead | None,
        after: StateRead | None,
    ) -> bool: ...


@dataclass(frozen=True)
class ExecutionRequest:
    subject_assertion: str
    signed_grant: SignedAuthorizationGrant
    signed_decision: SignedDecisionToken
    tool_name: str
    arguments: Mapping[str, Any]
    issuer: str
    policy_version: str


@dataclass(frozen=True)
class ExecutionOutcome:
    status: str
    executed: bool
    result: Mapping[str, Any] | None = None
    reconciliation: ReconciliationResult | None = None
    reason: str = ""
    compensation_status: str = "not_required"


class TestToolExecutor:
    """Local test/demo executor; performs no external side effects."""

    __test__ = False

    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []

    async def execute(self, tool_name: str, arguments: Mapping[str, Any]) -> Mapping[str, Any]:
        self.calls.append((tool_name, dict(arguments)))
        return {"simulated": True, "tool_name": tool_name}


class ExecutionGateway:
    def __init__(
        self,
        *,
        keyring: Ed25519Keyring,
        authorization_store: OneUseStore,
        policies: SQLitePolicyRegistry,
        tools: ToolPolicyRegistry,
        executor: AuthorizedToolExecutor,
        subject_signing_key: str | bytes,
        state_reader: StateReader | None = None,
        incident_sink: IncidentSink | None = None,
        compensation: CompensationExecutor | None = None,
        revocations: RevocationRegistry | None = None,
        audit: AuditRecorder | None = None,
    ) -> None:
        self.keyring = keyring
        self.authorization_store = authorization_store
        self.policies = policies
        self.tools = tools
        self.executor = executor
        self.subject_signing_key = subject_signing_key
        self.state_reader = state_reader
        self.incident_sink = incident_sink
        self.compensation = compensation
        self.revocations = revocations
        self.audit = audit

    async def execute(self, request: ExecutionRequest) -> ExecutionOutcome:
        action_arguments = dict(request.arguments)
        request = replace(request, arguments=MappingProxyType(action_arguments))
        try:
            verified_subject = verify_subject_assertion(request.subject_assertion, self.subject_signing_key)
        except SubjectAssertionError as exc:
            raise AuthorizationError("signed subject assertion is invalid") from exc
        subject = verified_subject.identity
        grant = request.signed_grant.grant
        token = self.keyring.verify_decision(request.signed_decision)
        if token.subject_id != subject.subject_id or token.tenant_id != subject.tenant_id:
            raise AuthorizationError("decision token subject or tenant mismatch")
        if token.grant_id != grant.grant_id or token.tool_name != request.tool_name:
            raise AuthorizationError("decision token does not match the grant or tool")
        if token.resource_id != action_arguments.get("resource_id"):
            raise AuthorizationError("decision token resource does not match the action")
        if token.action_hash != canonical_action_hash(request.tool_name, action_arguments):
            raise AuthorizationError("action parameters changed after verification")
        if token.policy_version != request.policy_version:
            raise AuthorizationError("decision token policy version mismatch")
        spec = self.tools.get(request.tool_name)
        normalized_arguments = self.tools.validate(request.tool_name, action_arguments)
        policy = self.policies.get(token.policy_id, request.policy_version, subject.tenant_id)
        self._validate_policy(policy, request, spec, normalized_arguments, subject)
        self.keyring.verify_grant(
            request.signed_grant,
            subject_id=subject.subject_id,
            tenant_id=subject.tenant_id,
            tool_name=request.tool_name,
            arguments=action_arguments,
            issuer=request.issuer,
            currency=str(request.arguments.get("currency")) if request.arguments.get("currency") is not None else None,
        )
        if spec.money_argument and (
            grant.amount is None or grant.currency != action_arguments.get(spec.currency_argument)
        ):
            raise AuthorizationError("financial actions require amount and currency-bound grants")
        if "recipient" in action_arguments and grant.recipient != action_arguments["recipient"]:
            raise AuthorizationError("grant must bind the exact recipient")
        if spec.resource_argument and spec.resource_argument in action_arguments:
            if grant.resource_id != action_arguments[spec.resource_argument]:
                raise AuthorizationError("grant must bind the exact resource")
        if verified_subject.expires_at <= int(time.time()):
            raise AuthorizationError("subject assertion expired")
        if self.revocations is None and spec.risk_level in {"high", "critical"}:
            raise AuthorizationError("high-risk execution requires a revocation registry")
        if self.revocations is not None:
            self.revocations.verify_current(verified_subject)
        if spec.risk_level in {"high", "critical"} and self.state_reader is None:
            raise AuthorizationError("high-risk execution requires a trusted StateReader")
        before_state = None
        if self.state_reader is not None:
            try:
                before_state = self.state_reader.read_state(
                    tenant_id=subject.tenant_id,
                    resource_id=action_arguments.get("resource_id"),
                )
            except Exception as exc:
                if spec.risk_level in {"high", "critical"}:
                    raise AuthorizationError("trusted pre-execution state is unavailable") from exc
        if spec.risk_level in {"high", "critical"} and before_state is None:
            raise AuthorizationError("trusted pre-execution state is unavailable")
        entries = (
            ("grant", grant.jti, grant.expires_at),
            ("decision", token.jti, token.expires_at),
        )
        if not self.authorization_store.consume_many(entries):
            raise AuthorizationError("grant or decision token expired or already used")

        if self.audit is not None:
            self.audit.record(
                AuditEvent(
                    reason_code="execution_started",
                    request_id=token.decision_id,
                    subject_id=subject.subject_id,
                    session_id=verified_subject.session_id,
                    tool_name=request.tool_name,
                    args_sha256=token.action_hash,
                    decision="ALLOW",
                    authorized=True,
                    reconciliation_status="pending",
                )
            )
        try:
            result = self.executor.execute(request.tool_name, MappingProxyType(normalized_arguments))
            if inspect.isawaitable(result):
                result = await result
            if not isinstance(result, Mapping):
                raise TypeError("tool executor must return an object")
        except Exception:
            if self.audit is not None:
                self.audit.record(
                    AuditEvent(
                        reason_code="execution_result_unknown",
                        request_id=token.decision_id,
                        subject_id=subject.subject_id,
                        session_id=verified_subject.session_id,
                        tool_name=request.tool_name,
                        args_sha256=token.action_hash,
                        decision="EXECUTION_RESULT_UNKNOWN",
                        authorized=True,
                        reconciliation_status="UNKNOWN",
                    )
                )
            return ExecutionOutcome("EXECUTION_RESULT_UNKNOWN", True, reason="Executor result is unknown.")

        reconciliation, actual_state = self._reconcile(request, policy, token.action_hash, subject)
        status = "EXECUTED"
        compensation_status = "not_required"
        if reconciliation.status == ReconciliationStatus.UNKNOWN:
            status = "EXECUTED_STATE_UNKNOWN"
        elif reconciliation.status == ReconciliationStatus.REQUIRES_INVESTIGATION:
            status = "EXECUTED_REQUIRES_INVESTIGATION"
            compensation_status = "unavailable"
            if self.compensation is not None:
                try:
                    compensated = self.compensation.compensate(request, before_state, actual_state)
                    if inspect.isawaitable(compensated):
                        compensated = await compensated
                    compensation_status = "completed" if compensated else "failed"
                except Exception:
                    compensation_status = "failed"
            if self.revocations is not None:
                try:
                    self.revocations.revoke_session(verified_subject.session_id, "post_execution_state_drift")
                except Exception:
                    compensation_status += "_revocation_failed"
        if self.audit is not None:
            try:
                self.audit.record(
                    AuditEvent(
                        reason_code=status.lower(),
                        request_id=token.decision_id,
                        subject_id=subject.subject_id,
                        session_id=verified_subject.session_id,
                        tool_name=request.tool_name,
                        args_sha256=token.action_hash,
                        decision=status,
                        authorized=True,
                        reconciliation_status=reconciliation.status.value,
                    )
                )
            except Exception:
                return ExecutionOutcome(
                    "EXECUTED_AUDIT_FAILURE",
                    True,
                    result,
                    reconciliation,
                    "The action executed, but its final audit record could not be written.",
                    compensation_status,
                )
        return ExecutionOutcome(status, True, result, reconciliation, compensation_status=compensation_status)

    @staticmethod
    def _validate_policy(
        policy: PolicyDocument,
        request: ExecutionRequest,
        spec: Any,
        arguments: Mapping[str, Any],
        subject: SubjectIdentity,
    ) -> None:
        if policy.version != request.policy_version or request.tool_name not in policy.allowed_tools:
            raise AuthorizationError("tool or policy version is not permitted")
        if policy.allowed_actions and not (
            request.tool_name in policy.allowed_actions or spec.operation in policy.allowed_actions
        ):
            raise AuthorizationError("action type is not permitted by policy")
        if not subject.roles.intersection(policy.allowed_roles):
            raise AuthorizationError("subject role is not permitted by policy")
        required = policy.required_arguments.get(request.tool_name, frozenset())
        if not required.issubset(arguments):
            raise AuthorizationError("required policy argument is missing")
        resource_id = arguments.get(spec.resource_argument) if spec.resource_argument else None
        if policy.allowed_resources and resource_id not in policy.allowed_resources:
            raise AuthorizationError("resource is not permitted by policy")
        if spec.money_argument:
            amount = arguments[spec.money_argument]
            currency = arguments[spec.currency_argument]
            if not policy.permits_amount(amount, currency):
                raise AuthorizationError("amount or currency is not permitted by policy")
        if policy.requires_additional_approval and request.signed_grant.grant.approval_method not in policy.required_approvals:
            raise AuthorizationError("required transaction approval is missing")

    def _reconcile(
        self,
        request: ExecutionRequest,
        policy: PolicyDocument,
        action_hash: str,
        subject: SubjectIdentity,
    ) -> tuple[ReconciliationResult, StateRead | None]:
        if self.state_reader is None:
            return ReconciliationResult(
                ReconciliationStatus.UNKNOWN,
                reason="No trusted StateReader is configured.",
            ), None
        resource_id = request.arguments.get("resource_id")
        try:
            actual = self.state_reader.read_state(tenant_id=subject.tenant_id, resource_id=resource_id)
        except Exception:
            return ReconciliationResult(
                ReconciliationStatus.UNKNOWN,
                reason="Trusted post-execution state could not be read.",
            ), None
        expected = {
            key: value
            for key, value in request.arguments.items()
            if key in {"amount", "currency", "recipient", "resource_id", "ticket_id"}
        }
        try:
            result = reconcile_state(
                expected=expected,
                actual=actual,
                action_hash=action_hash,
                tenant_id=subject.tenant_id,
                incidents=self.incident_sink,
            )
        except Exception:
            result = ReconciliationResult(
                ReconciliationStatus.REQUIRES_INVESTIGATION,
                reason="State drift found, but incident reporting failed.",
            )
        return result, actual
