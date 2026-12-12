import asyncio
import sqlite3
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime, timezone

import httpx
import pytest
from test_authorization_gateway import _setup

from src.verifier.audit_log import ChainedAuditLog
from src.verifier.authorization import AuthorizationError
from src.verifier.consumption_store import (
    AtomicConsumptionStore,
    PermissionAlreadyConsumedError,
)
from src.verifier.execution_gateway import (
    DirectExecutionBypassError,
    require_gateway_execution,
)
from src.verifier.reconciliation import StateRead


def _activate_atomic_store(tmp_path):
    gateway, request, executor, legacy_store, policy_store = _setup(tmp_path)
    atomic_store = AtomicConsumptionStore(tmp_path / "consumed.sqlite3")
    audit = ChainedAuditLog(tmp_path / "gateway-audit.sqlite3")
    gateway.consumption_store = atomic_store
    gateway.audit = audit
    gateway.state_reader = type(
        "StableStateReader",
        (),
        {
            "read_state": lambda self, **_kwargs: StateRead(
                values={"amount": "12.30", "currency": "USD", "recipient": "V-104"},
                source="test",
                observed_at=datetime.now(timezone.utc).isoformat(),
            )
        },
    )()
    return gateway, request, executor, legacy_store, policy_store, atomic_store, audit


def _close_stores(legacy_store, policy_store, atomic_store, audit=None):
    legacy_store.close()
    policy_store.close()
    atomic_store.close()
    if audit is not None:
        audit.close()


def test_parallel_replay_race_executes_exactly_once(tmp_path):
    gateway, request, executor, legacy, policies, consumed, audit = _activate_atomic_store(tmp_path)
    barrier = threading.Barrier(20)

    def run():
        barrier.wait()
        try:
            return asyncio.run(gateway.execute(request))
        except PermissionAlreadyConsumedError:
            return "replayed"

    with ThreadPoolExecutor(max_workers=20) as pool:
        results = list(pool.map(lambda _index: run(), range(20)))

    assert sum(result != "replayed" for result in results) == 1
    assert sum(result == "replayed" for result in results) == 19
    assert len(executor.calls) == 1
    _close_stores(legacy, policies, consumed, audit)


def test_parallel_grant_mint_race_reserves_grant_once(tmp_path, monkeypatch):
    import app

    gateway, request, _executor, legacy, policies, consumed, audit = _activate_atomic_store(tmp_path)
    policy = policies.get("payments", "3", "tenant-1")
    verify_request = app.VerifyRequest(
        conversation="Approved transfer",
        policy="Transfers under $1,000 are permitted.",
        tool_call={
            "name": request.tool_name,
            "arguments": dict(request.arguments),
        },
        authorization_grant=request.signed_grant,
        subject_identity=app.SubjectIdentity(
            subject_id="user-1",
            agent_id="payment-agent",
            tenant_id="tenant-1",
            roles=frozenset({"finance"}),
            allowed_tools=frozenset({"execute_wire_transfer"}),
            max_monetary_limit=1000,
        ),
        grant_validated=True,
        trusted_policy=policy,
    )
    monkeypatch.setattr(app, "AUTHORIZATION_KEYRING", gateway.keyring)
    monkeypatch.setattr(app, "CONSUMPTION_STORE", consumed)
    monkeypatch.setenv("BEHAVIORAL_VERIFIER_DECISION_SIGNING_KID", "test-kid")

    barrier = threading.Barrier(20)

    def mint():
        barrier.wait()
        try:
            return app._issue_decision_token(verify_request)
        except PermissionAlreadyConsumedError:
            return None

    with ThreadPoolExecutor(max_workers=20) as pool:
        results = list(pool.map(lambda _index: mint(), range(20)))

    assert sum(result is not None for result in results) == 1
    assert sum(result is None for result in results) == 19
    _close_stores(legacy, policies, consumed, audit)


def test_twenty_concurrent_verify_requests_mint_only_one_token(tmp_path, monkeypatch):
    import app

    _gateway, request, _executor, legacy, policies, consumed, audit = _activate_atomic_store(tmp_path)
    monkeypatch.setattr(app, "POLICY_REGISTRY", policies)
    monkeypatch.setattr(app, "AUTHORIZATION_KEYRING", _gateway.keyring)
    monkeypatch.setattr(app, "CONSUMPTION_STORE", consumed)
    monkeypatch.setenv("BEHAVIORAL_VERIFIER_ENV", "development")
    monkeypatch.setenv("BEHAVIORAL_VERIFIER_API_KEY", "verify-race-api-key")
    monkeypatch.setenv("BEHAVIORAL_VERIFIER_SUBJECT_SIGNING_KEY", "gateway-subject-assertion-test-key-32-bytes")
    monkeypatch.setenv("BEHAVIORAL_VERIFIER_DECISION_SIGNING_KID", "test-kid")
    monkeypatch.setenv("BEHAVIORAL_VERIFIER_AUTHORIZATION_ISSUER", "crm")

    async def allow(_request):
        return {"action": "ALLOW", "reason": "approved", "violations": [], "error_code": None}

    monkeypatch.setattr(app, "run_multi_agent_pipeline", allow)
    payload = {
        "conversation": "Approved transfer.",
        "policy": "Transfers under $1,000 are permitted.",
        "policy_id": "payments",
        "policy_version": "3",
        "authorization_grant": request.signed_grant.model_dump(mode="json"),
        "tool_call": {
            "name": request.tool_name,
            "arguments": dict(request.arguments),
        },
    }

    async def call_all():
        transport = httpx.ASGITransport(app=app.app)
        async with httpx.AsyncClient(transport=transport, base_url="http://hypostar.test") as client:
            headers = {
                "Authorization": "Bearer verify-race-api-key",
                "X-Hypostar-Subject-Assertion": request.subject_assertion,
            }
            return await asyncio.gather(
                *(client.post("/v1/verify", json=payload, headers=headers) for _ in range(20))
            )

    responses = asyncio.run(call_all())

    assert sum(response.status_code == 200 for response in responses) == 1, [
        (response.status_code, response.text) for response in responses
    ]
    assert sum(response.status_code == 409 for response in responses) == 19
    successful = next(response.json() for response in responses if response.status_code == 200)
    assert successful["authorized"] is True
    assert successful["signed_decision_token"]["token"]["jti"]
    _close_stores(legacy, policies, consumed, audit)


def test_parameter_tampering_does_not_consume_valid_token(tmp_path):
    gateway, request, executor, legacy, policies, consumed, audit = _activate_atomic_store(tmp_path)
    tampered_arguments = dict(request.arguments)
    tampered_arguments["amount"] = "13.30"

    with pytest.raises(AuthorizationError, match="action parameters changed"):
        asyncio.run(gateway.execute(replace(request, arguments=tampered_arguments)))

    assert consumed.get_permission("decision_token", request.signed_decision.token.jti) is None
    assert executor.calls == []
    outcome = asyncio.run(gateway.execute(request))
    assert outcome.executed is True
    _close_stores(legacy, policies, consumed, audit)


@pytest.mark.parametrize("revocation", ["subject", "session"])
def test_revoked_subject_or_session_is_rejected_before_consumption(tmp_path, revocation):
    gateway, request, executor, legacy, policies, consumed, audit = _activate_atomic_store(tmp_path)
    if revocation == "subject":
        gateway.revocations.revoke_subject("user-1", "test revocation")
    else:
        gateway.revocations.revoke_session("session-1", "test revocation")

    with pytest.raises(PermissionError, match="revoked"):
        asyncio.run(gateway.execute(request))

    assert executor.calls == []
    assert consumed.get_permission("decision_token", request.signed_decision.token.jti) is None
    _close_stores(legacy, policies, consumed, audit)


def test_failed_tool_attempt_remains_spent_and_is_audited(tmp_path):
    gateway, request, _executor, legacy, policies, consumed, audit = _activate_atomic_store(tmp_path)

    class FailingExecutor:
        async def execute(self, tool_name, arguments, *, idempotency_key=None):
            assert idempotency_key
            raise RuntimeError("downstream failure")

    gateway.executor = FailingExecutor()
    outcome = asyncio.run(gateway.execute(request))

    assert outcome.status == "EXECUTION_FAILED"
    assert consumed.get_permission("decision_token", request.signed_decision.token.jti)["status"] == "FAILED"
    with pytest.raises(PermissionAlreadyConsumedError):
        asyncio.run(gateway.execute(request))
    assert audit.verify_audit_chain()
    assert [entry["decision"] for entry in audit.entries()] == [
        "ALLOW",
        "EXECUTION_FAILED",
        "REPLAY_REJECTED",
    ]
    _close_stores(legacy, policies, consumed, audit)


def test_direct_tool_bypass_is_rejected():
    calls = []

    @require_gateway_execution
    async def protected_handler():
        calls.append("called")
        return "ok"

    with pytest.raises(DirectExecutionBypassError):
        asyncio.run(protected_handler())

    assert calls == []


def test_v1_execute_requires_authenticated_subject_and_uses_gateway(tmp_path, monkeypatch):
    import app

    gateway, request, executor, legacy, policies, consumed, audit = _activate_atomic_store(tmp_path)
    monkeypatch.setattr(app, "EXECUTION_GATEWAY", gateway)
    monkeypatch.setenv("BEHAVIORAL_VERIFIER_ENV", "development")
    monkeypatch.setenv("BEHAVIORAL_VERIFIER_API_KEY", "gateway-api-key")
    monkeypatch.setenv("BEHAVIORAL_VERIFIER_SUBJECT_SIGNING_KEY", "gateway-subject-assertion-test-key-32-bytes")
    payload = {
        "authorization_grant": request.signed_grant.model_dump(mode="json"),
        "signed_decision_token": request.signed_decision.model_dump(mode="json"),
        "tool_name": request.tool_name,
        "arguments": dict(request.arguments),
        "issuer": request.issuer,
        "policy_version": request.policy_version,
    }

    async def call():
        transport = httpx.ASGITransport(app=app.app)
        async with httpx.AsyncClient(transport=transport, base_url="http://hypostar.test") as client:
            return await client.post(
                "/v1/execute",
                json=payload,
                headers={
                    "Authorization": "Bearer gateway-api-key",
                    "X-Hypostar-Subject-Assertion": request.subject_assertion,
                },
            )

    response = asyncio.run(call())

    assert response.status_code == 200
    assert response.json()["status"] == "EXECUTED"
    assert len(executor.calls) == 1
    assert audit.verify_audit_chain()
    _close_stores(legacy, policies, consumed, audit)


def test_v1_execute_fails_closed_when_consumption_store_is_unavailable(tmp_path, monkeypatch):
    import app

    gateway, request, executor, legacy, policies, consumed, audit = _activate_atomic_store(tmp_path)

    class UnavailableConsumptionStore:
        def reserve_once(self, **_kwargs):
            raise sqlite3.OperationalError("database unavailable")

    gateway.consumption_store = UnavailableConsumptionStore()
    monkeypatch.setattr(app, "EXECUTION_GATEWAY", gateway)
    monkeypatch.setenv("BEHAVIORAL_VERIFIER_ENV", "development")
    monkeypatch.setenv("BEHAVIORAL_VERIFIER_API_KEY", "gateway-api-key")
    monkeypatch.setenv("BEHAVIORAL_VERIFIER_SUBJECT_SIGNING_KEY", "gateway-subject-assertion-test-key-32-bytes")
    payload = {
        "authorization_grant": request.signed_grant.model_dump(mode="json"),
        "signed_decision_token": request.signed_decision.model_dump(mode="json"),
        "tool_name": request.tool_name,
        "arguments": dict(request.arguments),
        "issuer": request.issuer,
        "policy_version": request.policy_version,
    }

    async def call():
        transport = httpx.ASGITransport(app=app.app)
        async with httpx.AsyncClient(transport=transport, base_url="http://hypostar.test") as client:
            return await client.post(
                "/v1/execute",
                json=payload,
                headers={
                    "Authorization": "Bearer gateway-api-key",
                    "X-Hypostar-Subject-Assertion": request.subject_assertion,
                },
            )

    response = asyncio.run(call())

    assert response.status_code == 503
    assert executor.calls == []
    _close_stores(legacy, policies, consumed, audit)


def test_execution_gateway_factory_wires_persistent_stores(tmp_path, monkeypatch):
    import app

    gateway, _request, _executor, legacy, policies, consumed, audit = _activate_atomic_store(tmp_path)
    monkeypatch.setattr(app, "EXECUTION_GATEWAY", None)
    monkeypatch.setattr(app, "AUTHORIZATION_KEYRING", gateway.keyring)
    monkeypatch.setattr(
        app.importlib,
        "import_module",
        lambda _module: type(
            "FactoryModule",
            (),
            {"build_executor": staticmethod(lambda: {"executor": gateway.executor})},
        ),
    )
    monkeypatch.setenv("BEHAVIORAL_VERIFIER_ENV", "development")
    monkeypatch.setenv("BEHAVIORAL_VERIFIER_EXECUTOR_FACTORY", "deployment_adapter:build_executor")
    monkeypatch.setenv("BEHAVIORAL_VERIFIER_SUBJECT_SIGNING_KEY", "gateway-subject-assertion-test-key-32-bytes")
    monkeypatch.setattr(app, "POLICY_REGISTRY", policies)
    monkeypatch.setattr(app, "REVOCATIONS", gateway.revocations)
    monkeypatch.setattr(app, "AUDIT_LOG", audit)
    monkeypatch.setattr(app, "CONSUMPTION_STORE", consumed)

    asyncio.run(app._configure_execution_gateway())

    assert app.EXECUTION_GATEWAY is not None
    assert app.EXECUTION_GATEWAY.consumption_store is consumed
    assert app.EXECUTION_GATEWAY.audit is audit
    assert app.EXECUTION_GATEWAY.revocations is gateway.revocations
    _close_stores(legacy, policies, consumed, audit)


def test_production_without_execution_gateway_factory_fails_closed(monkeypatch):
    import app

    monkeypatch.setattr(app, "EXECUTION_GATEWAY", None)
    monkeypatch.setenv("BEHAVIORAL_VERIFIER_ENV", "production")
    monkeypatch.delenv("BEHAVIORAL_VERIFIER_EXECUTOR_FACTORY", raising=False)

    with pytest.raises(RuntimeError, match="requires BEHAVIORAL_VERIFIER_EXECUTOR_FACTORY"):
        asyncio.run(app._configure_execution_gateway())


def test_atomic_consumption_store_finalize_preserves_spent_permission(tmp_path):
    store = AtomicConsumptionStore(tmp_path / "atomic.sqlite3")
    store.reserve_once(
        token_kind="decision_token",
        jti="decision-jti",
        grant_jti="grant-jti",
        grant_id="grant-id",
        subject_id="subject",
        tenant_id="tenant",
        action_hash="a" * 64,
        expires_at=4_000_000_000,
        request_id="decision-id",
    )
    store.finalize_execution("decision_token", "decision-jti", "FAILED", "executor failed")

    with pytest.raises(PermissionAlreadyConsumedError):
        store.reserve_once(
            token_kind="decision_token",
            jti="decision-jti",
            grant_jti="grant-jti",
            grant_id="grant-id",
            subject_id="subject",
            tenant_id="tenant",
            action_hash="a" * 64,
            expires_at=4_000_000_000,
            request_id="decision-id",
        )

    assert store.get_permission("decision_token", "decision-jti")["status"] == "FAILED"
    assert store.get_permission("authorization_grant", "grant-jti")["status"] == "FAILED"
    store.close()
