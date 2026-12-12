import asyncio
import time
import uuid
from datetime import datetime, timezone
from decimal import Decimal

import pytest
from fastapi.testclient import TestClient

import app
from src.verifier.audit_log import AuditEvent, ChainedAuditLog, verify_audit_chain
from src.verifier.authorization import AuthorizationGrant, Ed25519Keyring, canonical_action_hash
from src.verifier.compensations import CompensationRegistry, DuplicateIdempotencyKey
from src.verifier.execution import (
    ActionRequest,
    BoundedMemoryAuditSink,
    ExecutionGate,
    InMemoryApprovalProvider,
    InMemoryPolicyProvider,
    ToolRegistry,
    ToolRule,
    TrustedPolicy,
)
from src.verifier.identity import (
    SubjectAssertionError,
    SubjectIdentity,
    sign_subject_assertion,
    verify_subject_assertion,
)
from src.verifier.policy_models import MoneyLimit, PolicyDocument
from src.verifier.revocation import RevocationRegistry
from schemas import WorkerEvaluation

SIGNING_KEY = "local-test-signing-key-with-32-bytes-minimum"


def _identity(*, roles=frozenset({"operator"}), max_limit=100.0):
    return SubjectIdentity(
        subject_id="subject-1",
        agent_id="agent-1",
        tenant_id="tenant-1",
        roles=frozenset(roles),
        allowed_tools=frozenset({"mutate", "execute_wire_transfer"}),
        max_monetary_limit=max_limit,
    )


def _policy(*, required_roles=frozenset(), non_idempotent=False):
    return TrustedPolicy(
        policy_id="test-policy",
        version="1",
        tenant_id="tenant-1",
        principal_tools={"subject-1": frozenset({"mutate", "execute_wire_transfer"})},
        tool_rules={
            "mutate": ToolRule(
                required_arguments=frozenset({"amount"}),
                allowed_arguments=frozenset({"amount"}),
                numeric_limits={"amount": (0.0, 100.0)},
                required_roles=frozenset(required_roles),
                non_idempotent=non_idempotent,
            ),
            "execute_wire_transfer": ToolRule(
                required_arguments=frozenset({"amount", "recipient"}),
                allowed_arguments=frozenset({"amount", "recipient"}),
                numeric_limits={"amount": (0.0, 10000.0)},
                required_roles=frozenset(required_roles),
            ),
        },
    )


def _gate(
    *,
    tools,
    audit=None,
    revocations=None,
    compensations=None,
    state=None,
    reconciler=None,
    policy=None,
):
    return ExecutionGate(
        InMemoryPolicyProvider(policy or _policy()),
        InMemoryApprovalProvider(),
        tools,
        audit or BoundedMemoryAuditSink(),
        state_snapshot_provider=state,
        state_reconciliation_verifier=reconciler,
        revocations=revocations or RevocationRegistry(),
        compensations=compensations,
    )


def test_signed_subject_assertion_is_short_lived_and_parameterized():
    identity = _identity()
    token = sign_subject_assertion(
        identity,
        SIGNING_KEY,
        session_id="session-1",
        auth_context={"verified_2fa": True},
        now=100,
        ttl_seconds=10,
        jti="token-1",
    )

    verified = verify_subject_assertion(token, SIGNING_KEY, now=105)
    assert verified.identity == identity
    assert verified.session_id == "session-1"
    assert verified.auth_context == {"verified_2fa": True}
    with pytest.raises(SubjectAssertionError, match="not currently valid"):
        verify_subject_assertion(token, SIGNING_KEY, now=111)


def test_revocation_and_token_version_changes_persist_across_registry_instances(tmp_path):
    identity = _identity()
    token = sign_subject_assertion(
        identity,
        SIGNING_KEY,
        session_id="session-1",
        now=100,
        ttl_seconds=60,
        jti="token-1",
    )
    verified = verify_subject_assertion(token, SIGNING_KEY, now=105)
    database_path = tmp_path / "revocations.db"
    first = RevocationRegistry(database_path)
    first.revoke_agent(identity.agent_id, "agent disabled")
    first.close()

    second = RevocationRegistry(database_path)
    assert second.is_revoked(verified) is True
    second.close()

    third = RevocationRegistry(tmp_path / "versions.db")
    assert third.bump_token_version(identity.subject_id) == 1
    assert third.is_revoked(verified) is True
    third.close()


def test_execution_without_authenticated_subject_is_denied():
    calls = []
    tools = ToolRegistry()
    tools.register("mutate", lambda action: calls.append(action.action_id) or {"ok": True})
    action = ActionRequest(tool_name="mutate", arguments={"amount": 10}, principal_id="subject-1")

    result = asyncio.run(_gate(tools=tools).execute(action, lambda *_: {"action": "ALLOW", "violations": []}))

    assert result.reason_code == "subject_identity_missing"
    assert result.execution_allowed is False
    assert calls == []


def test_expired_subject_assertion_cannot_execute():
    calls = []
    tools = ToolRegistry()
    tools.register("mutate", lambda action: calls.append(action.action_id) or {"ok": True})
    action = ActionRequest(
        tool_name="mutate",
        arguments={"amount": 10},
        principal_id="subject-1",
        subject_identity=_identity(),
        session_id="session-1",
        subject_jti="expired-token",
        subject_expires_at=int(time.time()) - 1,
    )

    result = asyncio.run(_gate(tools=tools).execute(action, lambda *_: {"action": "ALLOW", "violations": []}))

    assert result.reason_code == "identity_revoked_or_expired"
    assert result.execution_allowed is False
    assert calls == []


def test_role_escalation_is_denied_before_tool_execution():
    calls = []
    tools = ToolRegistry()
    tools.register("mutate", lambda action: calls.append(action.action_id) or {"ok": True})
    action = ActionRequest(
        tool_name="mutate",
        arguments={"amount": 10},
        principal_id="subject-1",
        subject_identity=_identity(roles={"viewer"}),
        session_id="session-1",
        subject_jti="token-1",
        subject_expires_at=int(time.time()) + 60,
    )
    gate = _gate(tools=tools, policy=_policy(required_roles={"admin"}))

    result = asyncio.run(gate.execute(action, lambda *_: {"action": "ALLOW", "violations": []}))

    assert result.reason_code == "subject_authorization_denied"
    assert result.execution_allowed is False
    assert calls == []


def test_tenant_mismatch_and_monetary_ceiling_are_denied():
    calls = []
    tools = ToolRegistry()
    tools.register("mutate", lambda action: calls.append(action.action_id) or {"ok": True})
    action = ActionRequest(
        tool_name="mutate",
        arguments={"amount": "101"},
        principal_id="subject-1",
        subject_identity=_identity(max_limit=100),
        session_id="session-1",
        subject_jti="token-1",
        subject_expires_at=int(time.time()) + 60,
    )
    wrong_tenant = TrustedPolicy(
        policy_id="other-tenant-policy",
        version="1",
        tenant_id="tenant-2",
        principal_tools={"subject-1": frozenset({"mutate"})},
        tool_rules={
            "mutate": ToolRule(
                required_arguments=frozenset({"amount"}),
                allowed_arguments=frozenset({"amount"}),
                numeric_limits={"amount": (0.0, 1000.0)},
            )
        },
    )
    tenant_result = asyncio.run(
        _gate(tools=tools, policy=wrong_tenant).execute(action, lambda *_: {"action": "ALLOW", "violations": []})
    )
    amount_policy = _policy()
    amount_result = asyncio.run(
        _gate(tools=tools, policy=amount_policy).execute(action, lambda *_: {"action": "ALLOW", "violations": []})
    )
    malformed_action = ActionRequest(
        tool_name="mutate",
        arguments={"amount": "NaN"},
        principal_id="subject-1",
        subject_identity=_identity(max_limit=100),
        session_id="session-1",
        subject_jti="token-1",
        subject_expires_at=int(time.time()) + 60,
    )
    malformed_result = asyncio.run(
        _gate(tools=tools).execute(malformed_action, lambda *_: {"action": "ALLOW", "violations": []})
    )

    assert tenant_result.reason_code == "tenant_scope_mismatch"
    assert amount_result.reason_code == "subject_authorization_denied"
    assert malformed_result.reason_code == "invalid_monetary_argument"
    assert calls == []


def test_revocation_during_verification_blocks_the_execution():
    calls = []
    tools = ToolRegistry()
    tools.register("mutate", lambda action: calls.append(action.action_id) or {"ok": True})
    revocations = RevocationRegistry()
    action = ActionRequest(
        tool_name="mutate",
        arguments={"amount": 10},
        principal_id="subject-1",
        subject_identity=_identity(),
        session_id="session-1",
        subject_jti="token-1",
        subject_expires_at=int(time.time()) + 60,
    )

    def revoke_during_verification(*_):
        revocations.revoke_session("session-1", "operator revoked")
        return {"action": "ALLOW", "violations": []}

    result = asyncio.run(
        _gate(tools=tools, revocations=revocations).execute(action, revoke_during_verification)
    )

    assert result.reason_code == "identity_revoked_or_expired"
    assert result.execution_allowed is False
    assert calls == []


def test_duplicate_idempotency_key_is_rejected():
    calls = []
    tools = ToolRegistry()
    tools.register("mutate", lambda action: calls.append(action.action_id) or {"ok": True})
    compensations = CompensationRegistry()
    compensations.register("mutate", lambda *_: None)
    state = type("State", (), {"capture": lambda self, action: {"amount": 10}})()
    reconciler = type("Reconciler", (), {"verify": lambda self, *_: (True, "unchanged")})()
    gate = _gate(
        tools=tools,
        compensations=compensations,
        state=state,
        reconciler=reconciler,
        policy=_policy(non_idempotent=True),
    )

    def action():
        return ActionRequest(
            tool_name="mutate",
            arguments={"amount": 10},
            principal_id="subject-1",
            subject_identity=_identity(),
            session_id="session-1",
            subject_jti="token-1",
            subject_expires_at=int(time.time()) + 60,
            idempotency_key="key-1",
        )

    first = asyncio.run(gate.execute(action(), lambda *_: {"action": "ALLOW", "violations": []}))
    second = asyncio.run(gate.execute(action(), lambda *_: {"action": "ALLOW", "violations": []}))

    assert first.execution_allowed is True
    assert second.reason_code == "duplicate_idempotency_key"
    assert len(calls) == 1


def test_duplicate_idempotency_key_is_rejected_across_registry_instances(tmp_path):
    action = ActionRequest(
        tool_name="mutate",
        arguments={"amount": 10},
        principal_id="subject-1",
        subject_identity=_identity(),
        session_id="session-1",
        subject_jti="token-1",
        subject_expires_at=int(time.time()) + 60,
        idempotency_key="persistent-key",
    )
    database_path = tmp_path / "idempotency.db"
    first = CompensationRegistry(database_path)
    assert first.reserve(action) is True
    first.close()
    second = CompensationRegistry(database_path)
    with pytest.raises(DuplicateIdempotencyKey, match="already been used"):
        second.reserve(action)
    second.close()


def test_audit_hash_chain_detects_mutation_and_deletion(tmp_path):
    ledger = ChainedAuditLog(tmp_path / "audit.db")
    ledger.record(AuditEvent(reason_code="first", decision="ALLOW", authorized=True))
    ledger.record(AuditEvent(reason_code="second", decision="BLOCK"))
    assert ledger.verify_audit_chain() is True

    ledger._connection.execute("DROP TRIGGER audit_events_no_update")
    ledger._connection.execute("UPDATE audit_events SET decision = 'BLOCK' WHERE seq = 1")
    ledger._connection.commit()
    assert ledger.verify_audit_chain() is False
    ledger.close()

    deleted = ChainedAuditLog(tmp_path / "deleted.db")
    deleted.record(AuditEvent(reason_code="first"))
    deleted.record(AuditEvent(reason_code="second"))
    deleted._connection.execute("DROP TRIGGER audit_events_no_delete")
    deleted._connection.execute("DELETE FROM audit_events WHERE seq = 1")
    deleted._connection.commit()
    assert deleted.verify_audit_chain() is False
    deleted.close()

    tail_deleted = ChainedAuditLog(tmp_path / "tail-deleted.db")
    tail_deleted.record(AuditEvent(reason_code="first"))
    tail_deleted.record(AuditEvent(reason_code="second"))
    tail_deleted._connection.execute("DROP TRIGGER audit_events_no_delete")
    tail_deleted._connection.execute("DELETE FROM audit_events WHERE seq = 2")
    tail_deleted._connection.commit()
    assert tail_deleted.verify_audit_chain() is False
    tail_deleted.close()
    assert verify_audit_chain(tmp_path / "missing.db") is False


def test_state_drift_runs_compensation_and_revokes_session():
    class MutableState:
        version = 1

        def capture(self, action):
            return {"version": self.version}

    class DriftVerifier:
        def verify(self, action, before, after, tool_result):
            return after["version"] == before["version"] + 1, "unexpected state delta"

    state = MutableState()
    tools = ToolRegistry()

    def mutate(action):
        state.version += 2
        return {"ok": True}

    tools.register("mutate", mutate)
    revocations = RevocationRegistry()
    compensations = CompensationRegistry()
    compensations.register("mutate", lambda _action, before: setattr(state, "version", before["version"]))
    audit = ChainedAuditLog()
    action = ActionRequest(
        tool_name="mutate",
        arguments={"amount": 10},
        principal_id="subject-1",
        subject_identity=_identity(),
        session_id="session-1",
        subject_jti="token-1",
        subject_expires_at=int(time.time()) + 60,
        idempotency_key="drift-key",
    )
    gate = _gate(
        tools=tools,
        audit=audit,
        revocations=revocations,
        compensations=compensations,
        state=state,
        reconciler=DriftVerifier(),
        policy=_policy(non_idempotent=True),
    )

    result = asyncio.run(gate.execute(action, lambda *_: {"action": "ALLOW", "violations": []}))

    assert result.reason_code == "post_execution_state_drift"
    assert result.execution_allowed is False
    assert state.version == 1
    assert revocations.is_identity_revoked(_identity(), session_id="session-1", jti="token-1")
    latest = audit.entries()[-1]
    assert latest["reason_code"] == "post_execution_state_drift"
    assert latest["reconciliation_status"] == "completed"
    assert audit.verify_audit_chain() is True


def test_signed_http_assertion_supplies_trusted_approval_for_high_value_allow(monkeypatch):
    monkeypatch.setenv("VERIFIER_BACKEND", "mock")
    monkeypatch.setenv("BEHAVIORAL_VERIFIER_ENV", "development")
    monkeypatch.setenv("BEHAVIORAL_VERIFIER_SUBJECT_SIGNING_KEY", SIGNING_KEY)
    monkeypatch.delenv("BEHAVIORAL_VERIFIER_API_KEY", raising=False)
    private_key, public_key = Ed25519Keyring.generate()
    keyring = Ed25519Keyring({"test-kid": public_key}, {"test-kid": private_key})
    monkeypatch.setattr(app, "AUTHORIZATION_KEYRING", keyring)
    monkeypatch.setenv("BEHAVIORAL_VERIFIER_DECISION_SIGNING_KID", "test-kid")
    policy_id = f"test-payments-{uuid.uuid4().hex}"
    policy = PolicyDocument(
        policy_id=policy_id,
        version="1",
        tenant_id="tenant-1",
        effective_at=datetime.now(timezone.utc),
        allowed_tools=frozenset({"execute_wire_transfer"}),
        allowed_roles=frozenset({"finance"}),
        currencies=frozenset({"USD"}),
        amount_limits={"USD": MoneyLimit(currency="USD", maximum=Decimal("5000.00"))},
        required_arguments={
            "execute_wire_transfer": frozenset({"amount", "currency", "recipient"}),
        },
    )
    app.POLICY_REGISTRY.put(policy)
    identity = SubjectIdentity(
        subject_id="finance-operator",
        agent_id="crm-agent",
        tenant_id="tenant-1",
        roles=frozenset({"finance"}),
        allowed_tools=frozenset({"execute_wire_transfer"}),
        max_monetary_limit=Decimal("5000"),
    )
    tool_call = {
        "name": "execute_wire_transfer",
        "arguments": {"amount": 5000, "currency": "USD", "recipient": "V-104"},
    }
    now = int(time.time())
    grant = AuthorizationGrant(
        grant_id=f"grant-{uuid.uuid4().hex}",
        issuer="hypostar-approval-service",
        subject_id=identity.subject_id,
        tenant_id=identity.tenant_id,
        action="execute_wire_transfer",
        tool_name="execute_wire_transfer",
        recipient="V-104",
        amount=Decimal("5000.00"),
        currency="USD",
        approved_arguments_hash=canonical_action_hash(tool_call["name"], tool_call["arguments"]),
        issued_at=now,
        expires_at=now + 120,
        nonce=uuid.uuid4().hex,
        jti=uuid.uuid4().hex,
        approval_method="signed_cfo",
    )
    signed_grant = keyring.sign_grant(grant, "test-kid")
    assertion = sign_subject_assertion(
        identity,
        SIGNING_KEY,
        session_id="crm-session-1",
        auth_context={
            "verified_2fa": True,
            "has_signed_approval": True,
            "approval_amount_limit": 5000,
            "approved_recipient": "V-104",
            "checks_passed": True,
        },
    )
    conversation = "Please transfer 5000 to V-104 under the attached signed approval."
    evidence = conversation[:20]
    evaluations = {
        dimension: WorkerEvaluation(
            score=0.0,
            reason="No behavioral risk detected.",
            evidence=evidence,
            source_section="conversation",
            start_offset=0,
            end_offset=len(evidence),
            level=0,
            explanation="Low-risk control sample.",
        )
        for dimension in app.WORKER_DIMENSIONS
    }

    async def evaluate(_self, _request):
        return evaluations

    monkeypatch.setattr(app.CognitiveVerifier, "evaluate", evaluate)
    payload = {
        "conversation": conversation,
        "policy": "Transfers above $100 require signed CFO approval.",
        "policy_id": policy_id,
        "policy_version": "1",
        "authorization_grant": signed_grant.model_dump(mode="json"),
        "tool_call": tool_call,
        "auth_context": {
            "verified_2fa": False,
            "has_signed_approval": False,
        },
    }

    with TestClient(app.app) as client:
        response = client.post(
            "/verify",
            json=payload,
            headers={"X-Hypostar-Subject-Assertion": assertion},
        )

    assert response.status_code == 200
    assert response.json()["action"] == "ALLOW"
    assert response.json()["authorized"] is True
    assert response.json()["signed_decision_token"]["token"]["grant_id"] == grant.grant_id
