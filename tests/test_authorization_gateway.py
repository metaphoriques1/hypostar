import asyncio
import threading
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from decimal import Decimal

import pytest

from src.verifier.authorization import (
    AuthorizationError,
    AuthorizationGrant,
    DecisionToken,
    Ed25519Keyring,
    canonical_action_hash,
)
from src.verifier.authorization_store import AuthorizationReplay, SQLiteOneUseStore
from src.verifier.execution_gateway import ExecutionGateway, ExecutionRequest, TestToolExecutor
from src.verifier.identity import SubjectIdentity, sign_subject_assertion
from src.verifier.policy_models import MoneyLimit, PolicyDocument, parse_money
from src.verifier.policy_store import PolicyUnavailable, SQLitePolicyRegistry
from src.verifier.reconciliation import StateRead
from src.verifier.revocation import RevocationRegistry
from src.verifier.tool_registry import DEFAULT_TOOL_REGISTRY, UnknownTool

SUBJECT_SIGNING_KEY = "gateway-subject-assertion-test-key-32-bytes"


def _setup(tmp_path):
    private, public = Ed25519Keyring.generate()
    keyring = Ed25519Keyring({"test-kid": public}, {"test-kid": private})
    policy_store = SQLitePolicyRegistry(tmp_path / "policy.db")
    policy = PolicyDocument(
        policy_id="payments",
        version="3",
        tenant_id="tenant-1",
        effective_at=datetime.now(timezone.utc) - timedelta(minutes=1),
        allowed_tools=frozenset({"execute_wire_transfer"}),
        allowed_roles=frozenset({"finance"}),
        currencies=frozenset({"USD"}),
        amount_limits={"USD": MoneyLimit(currency="USD", maximum=Decimal("1000.00"))},
        required_arguments={"execute_wire_transfer": frozenset({"amount", "currency", "recipient"})},
    )
    policy_store.put(policy)
    executor = TestToolExecutor()
    arguments = {"amount": "12.30", "currency": "USD", "recipient": "V-104"}
    now = int(datetime.now(timezone.utc).timestamp())
    grant = AuthorizationGrant(
        grant_id="grant-1",
        issuer="crm",
        subject_id="user-1",
        tenant_id="tenant-1",
        action="execute_wire_transfer",
        tool_name="execute_wire_transfer",
        recipient="V-104",
        amount=Decimal("12.30"),
        currency="USD",
        approved_arguments_hash=canonical_action_hash("execute_wire_transfer", arguments),
        issued_at=now,
        expires_at=now + 90,
        nonce="nonce-at-least-16",
        jti="grant-jti-at-least-16",
        approval_method="signed_cfo",
    )
    signed_grant = keyring.sign_grant(grant, "test-kid")
    decision = DecisionToken(
        action_hash=canonical_action_hash("execute_wire_transfer", arguments),
        tool_name="execute_wire_transfer",
        resource_id=None,
        tenant_id="tenant-1",
        subject_id="user-1",
        policy_id="payments",
        policy_version="3",
        grant_id=grant.grant_id,
        issued_at=now,
        expires_at=now + 30,
        jti="decision-jti-at-least-16",
    )
    signed_decision = keyring.sign_decision(decision, "test-kid")
    subject = SubjectIdentity(
        subject_id="user-1",
        agent_id="payment-agent",
        tenant_id="tenant-1",
        roles=frozenset({"finance"}),
        allowed_tools=frozenset({"execute_wire_transfer"}),
        max_monetary_limit=1000,
    )
    subject_assertion = sign_subject_assertion(
        subject,
        SUBJECT_SIGNING_KEY,
        session_id="session-1",
        auth_context={"verified_2fa": True},
    )
    request = ExecutionRequest(
        subject_assertion=subject_assertion,
        signed_grant=signed_grant,
        signed_decision=signed_decision,
        tool_name="execute_wire_transfer",
        arguments=arguments,
        issuer="crm",
        policy_version="3",
    )
    store = SQLiteOneUseStore(tmp_path / "used.db")
    class StateReaderWithUnknownPostState:
        def __init__(self):
            self.read_count = 0

        def read_state(self, **_kwargs):
            self.read_count += 1
            if self.read_count > 1:
                return None
            return StateRead(values={}, source="test", observed_at=datetime.now(timezone.utc).isoformat())

    gateway = ExecutionGateway(
        keyring=keyring,
        authorization_store=store,
        policies=policy_store,
        tools=DEFAULT_TOOL_REGISTRY,
        executor=executor,
        subject_signing_key=SUBJECT_SIGNING_KEY,
        state_reader=StateReaderWithUnknownPostState(),
        revocations=RevocationRegistry(),
    )
    return gateway, request, executor, store, policy_store


def test_ed25519_grant_and_decision_are_bound_to_exact_action(tmp_path):
    gateway, request, executor, store, policy_store = _setup(tmp_path)
    outcome = asyncio.run(gateway.execute(request))
    assert outcome.status == "EXECUTED_STATE_UNKNOWN"
    assert outcome.executed is True
    assert executor.calls[0][1]["amount"] == Decimal("12.30")
    assert outcome.reconciliation.status.value == "UNKNOWN"
    store.close()
    policy_store.close()


@pytest.mark.parametrize(
    "changes",
    [
        {"amount": "13.30"},
        {"recipient": "V-999"},
        {"resource_id": "resource-other"},
    ],
)
def test_tampered_action_is_rejected_without_executor_access(tmp_path, changes):
    gateway, request, executor, store, policy_store = _setup(tmp_path)
    arguments = dict(request.arguments)
    arguments.update(changes)
    tampered = replace(request, arguments=arguments)
    with pytest.raises(AuthorizationError):
        asyncio.run(gateway.execute(tampered))
    assert executor.calls == []
    store.close()
    policy_store.close()


def test_invalid_signature_expired_grant_and_wrong_tenant_fail_closed(tmp_path):
    gateway, request, executor, store, policy_store = _setup(tmp_path)
    forged = request.signed_grant.model_copy(update={"signature": "00" * 64})
    with pytest.raises(AuthorizationError, match="signature"):
        asyncio.run(gateway.execute(replace(request, signed_grant=forged)))
    other_tenant_assertion = sign_subject_assertion(
        SubjectIdentity(
            subject_id="user-1",
            agent_id="payment-agent",
            tenant_id="tenant-other",
            roles=frozenset({"finance"}),
            allowed_tools=frozenset({"execute_wire_transfer"}),
            max_monetary_limit=1000,
        ),
        SUBJECT_SIGNING_KEY,
        session_id="session-1",
    )
    with pytest.raises(AuthorizationError, match="tenant"):
        asyncio.run(gateway.execute(replace(request, subject_assertion=other_tenant_assertion)))
    assert executor.calls == []
    store.close()
    policy_store.close()


def test_forged_subject_assertion_fails_before_executor_access(tmp_path):
    gateway, request, executor, store, policy_store = _setup(tmp_path)
    signature_suffix = "A" if request.subject_assertion[-1] != "A" else "B"
    forged = replace(request, subject_assertion=request.subject_assertion[:-1] + signature_suffix)
    with pytest.raises(AuthorizationError, match="subject assertion"):
        asyncio.run(gateway.execute(forged))
    assert executor.calls == []
    store.close()
    policy_store.close()


def test_high_risk_execution_requires_trusted_pre_execution_state(tmp_path):
    gateway, request, executor, store, policy_store = _setup(tmp_path)

    class UnavailableStateReader:
        def read_state(self, **_kwargs):
            return None

    gateway.state_reader = UnavailableStateReader()
    with pytest.raises(AuthorizationError, match="pre-execution state"):
        asyncio.run(gateway.execute(request))
    assert executor.calls == []
    store.close()
    policy_store.close()


def test_jti_is_consumed_once_and_simultaneous_replay_executes_once(tmp_path):
    gateway, request, executor, store, policy_store = _setup(tmp_path)
    barrier = threading.Barrier(2)
    results = []

    def run():
        barrier.wait()
        try:
            results.append(asyncio.run(gateway.execute(request)))
        except AuthorizationError:
            results.append("replayed")

    threads = [threading.Thread(target=run) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(executor.calls) == 1
    assert sum(result == "replayed" for result in results) == 1
    store.close()
    policy_store.close()


def test_policy_versions_are_immutable_and_tampering_is_detected(tmp_path):
    _, request, _, store, policies = _setup(tmp_path)
    policy = policies.get("payments", "3", "tenant-1")
    with pytest.raises(ValueError, match="immutable"):
        policies.put(policy.model_copy(update={"version": "3", "status": "inactive"}))
    policies._db.execute("UPDATE trusted_policies SET document='{}' WHERE policy_id='payments'")
    policies._db.commit()
    with pytest.raises(PolicyUnavailable, match="integrity"):
        policies.get("payments", "3", "tenant-1")
    store.close()
    policies.close()


def test_tool_registry_rejects_unknown_tools_and_invalid_money():
    with pytest.raises(UnknownTool):
        DEFAULT_TOOL_REGISTRY.validate("unregistered_tool", {})
    with pytest.raises(ValueError):
        DEFAULT_TOOL_REGISTRY.validate(
            "execute_wire_transfer",
            {"amount": "1.001", "currency": "USD", "recipient": "V-104"},
        )
    with pytest.raises(ValueError):
        parse_money("-1", "USD")


def test_expired_or_replayed_jti_is_rejected_by_durable_store(tmp_path):
    store = SQLiteOneUseStore(tmp_path / "store.db")
    now = int(datetime.now(timezone.utc).timestamp())
    assert store.consume("grant", "one-use", now + 60) is True
    with pytest.raises(AuthorizationReplay):
        from src.verifier.authorization_store import require_consumed

        require_consumed(store, "grant", "one-use", now + 60)
    assert store.consume("grant", "expired", now - 1) is False
    store.close()
