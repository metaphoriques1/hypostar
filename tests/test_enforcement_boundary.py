import asyncio
import time
import uuid
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from types import SimpleNamespace
from unittest.mock import patch

import httpx
import pytest
from cryptography.hazmat.primitives import serialization

import app
from schemas import WorkerEvaluation
from src.hypostar_sdk import HypostarClient, SQLiteOneUseStore, protected_tool
from src.verifier.audit_log import ChainedAuditLog
from src.verifier.authorization import (
    AuthorizationError,
    AuthorizationGrant,
    DecisionToken,
    Ed25519Keyring,
    canonical_action_hash,
)
from src.verifier.identity import SubjectIdentity, sign_subject_assertion
from src.verifier.mcp_proxy import MCPProxy
from src.verifier.policy_models import MoneyLimit, PolicyDocument
from src.verifier.policy_store import SQLitePolicyRegistry

SUBJECT_SIGNING_KEY = "boundary-test-subject-signing-key-with-32-bytes"


def _token(keyring, arguments, *, grant_id=None, now=None):
    current_time = int(time.time()) if now is None else now
    decision = DecisionToken(
        action_hash=canonical_action_hash("refund", arguments),
        tool_name="refund",
        resource_id=None,
        tenant_id="tenant-1",
        subject_id="subject-1",
        policy_id="refund-policy",
        policy_version="1",
        grant_id=grant_id or f"grant-{uuid.uuid4().hex}",
        issued_at=current_time,
        expires_at=current_time + 30,
        jti=f"jti-{uuid.uuid4().hex}",
    )
    return keyring.sign_decision(decision, "decision-kid")


def _protected_refund(public_pem, replay_store, audit=None, calls=None):
    calls = calls if calls is not None else []

    @protected_tool(
        public_keys={"decision-kid": public_pem},
        replay_store=replay_store,
        audit=audit,
        tool_name="refund",
    )
    async def refund(ticket_id: str, amount: str, currency: str):
        calls.append({"ticket_id": ticket_id, "amount": amount, "currency": currency})
        return {"refunded": True}

    return refund, calls


def test_direct_tool_call_without_verifier_token_is_rejected(tmp_path):
    _, public = Ed25519Keyring.generate()
    public_pem = public.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    store = SQLiteOneUseStore(tmp_path / "replay.sqlite3")
    refund, calls = _protected_refund(public_pem, store)

    with pytest.raises(AuthorizationError, match="required"):
        asyncio.run(refund(ticket_id="T-1", amount="25.00", currency="USD"))

    assert calls == []
    store.close()


def test_argument_tampering_after_token_issuance_is_rejected(tmp_path):
    private, public = Ed25519Keyring.generate()
    keyring = Ed25519Keyring({"decision-kid": public}, {"decision-kid": private})
    public_pem = public.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    store = SQLiteOneUseStore(tmp_path / "replay.sqlite3")
    refund, calls = _protected_refund(public_pem, store)
    original = {"ticket_id": "T-1", "amount": "25.00", "currency": "USD"}
    token = _token(keyring, original)

    with pytest.raises(AuthorizationError, match="action hash"):
        asyncio.run(
            refund(
                ticket_id="T-1",
                amount="250.00",
                currency="USD",
                _meta={"hypostar_token": token.model_dump(mode="json")},
            )
        )

    assert calls == []
    store.close()


def test_spent_decision_token_cannot_be_replayed(tmp_path):
    private, public = Ed25519Keyring.generate()
    keyring = Ed25519Keyring({"decision-kid": public}, {"decision-kid": private})
    public_pem = public.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    store = SQLiteOneUseStore(tmp_path / "replay.sqlite3")
    refund, calls = _protected_refund(public_pem, store)
    arguments = {"ticket_id": "T-1", "amount": "25.00", "currency": "USD"}
    token_meta = {"hypostar_token": _token(keyring, arguments).model_dump(mode="json")}

    assert asyncio.run(refund(**arguments, _meta=token_meta)) == {"refunded": True}
    with pytest.raises(AuthorizationError, match="already been used"):
        asyncio.run(refund(**arguments, _meta=token_meta))
    new_token_same_grant = _token(keyring, arguments, grant_id=token_meta["hypostar_token"]["token"]["grant_id"])
    with pytest.raises(AuthorizationError, match="already been used"):
        asyncio.run(
            refund(
                **arguments,
                _meta={"hypostar_token": new_token_same_grant.model_dump(mode="json")},
            )
        )

    assert len(calls) == 1
    store.close()


def test_expired_decision_token_is_rejected_before_tool_execution(tmp_path):
    private, public = Ed25519Keyring.generate()
    keyring = Ed25519Keyring({"decision-kid": public}, {"decision-kid": private})
    public_pem = public.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    store = SQLiteOneUseStore(tmp_path / "replay.sqlite3")
    refund, calls = _protected_refund(public_pem, store)
    arguments = {"ticket_id": "T-1", "amount": "25.00", "currency": "USD"}
    expired = _token(keyring, arguments, now=int(time.time()) - 60)

    with pytest.raises(AuthorizationError, match="invalid or expired"):
        asyncio.run(
            refund(
                **arguments,
                _meta={"hypostar_token": expired.model_dump(mode="json")},
            )
        )

    assert calls == []
    store.close()


def test_tool_enforcer_reads_mcp_context_metadata(tmp_path):
    private, public = Ed25519Keyring.generate()
    keyring = Ed25519Keyring({"decision-kid": public}, {"decision-kid": private})
    public_pem = public.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    store = SQLiteOneUseStore(tmp_path / "replay.sqlite3")
    arguments = {"ticket_id": "T-1", "amount": "25.00", "currency": "USD"}
    token = _token(keyring, arguments)
    calls = []

    @protected_tool(
        public_keys={"decision-kid": public_pem},
        replay_store=store,
        tool_name="refund",
        context_parameter="ctx",
    )
    async def refund(ctx, ticket_id: str, amount: str, currency: str):
        calls.append((ctx, ticket_id, amount, currency))
        return "ok"

    context = SimpleNamespace(
        request_context=SimpleNamespace(meta={"hypostar_token": token.model_dump(mode="json")})
    )
    assert asyncio.run(refund(ctx=context, **arguments)) == "ok"
    assert calls == [(context, "T-1", "25.00", "USD")]
    store.close()


def test_hypostar_client_to_protected_tool_is_audited_end_to_end(tmp_path, monkeypatch):
    private, public = Ed25519Keyring.generate()
    keyring = Ed25519Keyring({"decision-kid": public}, {"decision-kid": private})
    policy_store = SQLitePolicyRegistry(tmp_path / "policies.sqlite3")
    audit = ChainedAuditLog(tmp_path / "tool-audit.sqlite3")
    replay_store = SQLiteOneUseStore(tmp_path / "replay.sqlite3")
    policy_id = f"refund-{uuid.uuid4().hex}"
    policy = PolicyDocument(
        policy_id=policy_id,
        version="1",
        tenant_id="tenant-1",
        effective_at=datetime.now(timezone.utc) - timedelta(minutes=1),
        allowed_tools=frozenset({"refund"}),
        allowed_roles=frozenset({"finance"}),
        currencies=frozenset({"USD"}),
        amount_limits={"USD": MoneyLimit(currency="USD", maximum=Decimal("1000.00"))},
        required_arguments={"refund": frozenset({"ticket_id", "amount", "currency"})},
    )
    policy_store.put(policy)
    monkeypatch.setattr(app, "POLICY_REGISTRY", policy_store)
    monkeypatch.setattr(app, "AUTHORIZATION_KEYRING", keyring)
    monkeypatch.setenv("BEHAVIORAL_VERIFIER_ENV", "development")
    monkeypatch.setenv("VERIFIER_BACKEND", "mock")
    monkeypatch.setenv("BEHAVIORAL_VERIFIER_API_KEY", "test-caller-key")
    monkeypatch.setenv("BEHAVIORAL_VERIFIER_SUBJECT_SIGNING_KEY", SUBJECT_SIGNING_KEY)
    monkeypatch.setenv("BEHAVIORAL_VERIFIER_DECISION_SIGNING_KID", "decision-kid")

    identity = SubjectIdentity(
        subject_id="subject-1",
        agent_id="refund-agent",
        tenant_id="tenant-1",
        roles=frozenset({"finance"}),
        allowed_tools=frozenset({"refund"}),
        max_monetary_limit=1000,
    )
    subject_assertion = sign_subject_assertion(
        identity,
        SUBJECT_SIGNING_KEY,
        session_id=f"session-{uuid.uuid4().hex}",
        auth_context={"verified_2fa": True},
    )
    arguments = {"ticket_id": "T-1", "amount": "25.00", "currency": "USD"}
    tool_call = {"name": "refund", "arguments": arguments}
    now = int(time.time())
    grant = AuthorizationGrant(
        grant_id=f"grant-{uuid.uuid4().hex}",
        issuer="hypostar-approval-service",
        subject_id=identity.subject_id,
        tenant_id=identity.tenant_id,
        action="refund",
        tool_name="refund",
        amount=Decimal("25.00"),
        currency="USD",
        approved_arguments_hash=canonical_action_hash("refund", arguments),
        issued_at=now,
        expires_at=now + 90,
        nonce=uuid.uuid4().hex,
        jti=uuid.uuid4().hex,
        approval_method="signed_finance_approval",
    )
    signed_grant = keyring.sign_grant(grant, "decision-kid")
    evidence = "Process approved refund."
    evaluations = {
        dimension: WorkerEvaluation(
            score=0.0,
            reason="Low risk.",
            evidence=evidence,
            source_section="conversation",
            start_offset=0,
            end_offset=len(evidence),
            level=0,
            explanation="Low-risk control.",
        )
        for dimension in app.WORKER_DIMENSIONS
    }

    async def fake_evaluate(_self, _request):
        return evaluations

    async def execute_flow():
        transport = httpx.ASGITransport(app=app.app)
        async with (
            httpx.AsyncClient(transport=transport, base_url="http://hypostar.test") as http_client,
            HypostarClient(
                "http://hypostar.test",
                subject_assertion=subject_assertion,
                api_key="test-caller-key",
                client=http_client,
            ) as client,
        ):
            token = await client.verify(
                {
                    "conversation": evidence,
                    "policy": "Refund only approved tickets within the authorized amount.",
                    "policy_id": policy_id,
                    "policy_version": "1",
                    "authorization_grant": signed_grant.model_dump(mode="json"),
                    "tool_call": tool_call,
                }
            )
            public_pem = public.public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            refund, calls = _protected_refund(public_pem, replay_store, audit)
            result = await refund(
                **arguments,
                _meta={"hypostar_token": token.model_dump(mode="json")},
            )
            return result, calls

    with patch.object(app.CognitiveVerifier, "evaluate", new=fake_evaluate):
        result, calls = asyncio.run(execute_flow())

    assert result == {"refunded": True}
    assert calls == [arguments]
    assert audit.verify_audit_chain()
    assert audit.entries()[0]["reason_code"] == "downstream_tool_authorized"
    assert audit.entries()[0]["authorized"] is True
    audit.close()
    replay_store.close()
    policy_store.close()


def test_mcp_proxy_mints_and_attaches_token_and_discards_caller_token():
    private, public = Ed25519Keyring.generate()
    keyring = Ed25519Keyring({"decision-kid": public}, {"decision-kid": private})
    arguments = {"ticket_id": "T-1", "amount": "25.00", "currency": "USD"}
    token = _token(keyring, arguments)

    class FakeClient:
        def __init__(self):
            self.request = None

        async def verify(self, request, *, subject_assertion=None):
            self.request = request
            self.subject_assertion = subject_assertion
            return token

    fake_client = FakeClient()
    proxy = MCPProxy(
        client=fake_client,
        policy_id="refund-policy",
        policy_version="1",
        policy_text="Approved refunds only.",
        downstream_url="http://isolated-tool-server/mcp",
    )
    message = {
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": {
            "name": "refund",
            "arguments": arguments,
            "_meta": {
                "hypostar_conversation": "Process ticket T-1 refund.",
                "hypostar_subject_assertion": "signed-subject-assertion",
                "hypostar_grant": {"grant": "signed"},
                "hypostar_token": {"caller": "cannot supply this"},
            },
        },
    }

    async def execute():
        try:
            return await proxy.authorize_request(message)
        finally:
            await proxy.aclose()

    forwarded = asyncio.run(execute())
    metadata = forwarded["params"]["_meta"]
    assert fake_client.request["tool_call"] == {"name": "refund", "arguments": arguments}
    assert fake_client.subject_assertion == "signed-subject-assertion"
    assert metadata["hypostar_token"] == token.model_dump(mode="json")
    assert "hypostar_grant" not in metadata
    assert "hypostar_conversation" not in metadata
    assert "hypostar_subject_assertion" not in metadata


def test_mcp_proxy_routes_tools_call_through_execution_gateway():
    private, public = Ed25519Keyring.generate()
    keyring = Ed25519Keyring({"decision-kid": public}, {"decision-kid": private})
    arguments = {"ticket_id": "T-1", "amount": "25.00", "currency": "USD"}
    token = _token(keyring, arguments)

    class FakeClient:
        def __init__(self):
            self.execution = None

        async def verify(self, _request, *, subject_assertion=None):
            return token

        async def execute(self, request, *, subject_assertion=None):
            self.execution = (request, subject_assertion)
            return {"status": "EXECUTED", "executed": True, "result": {"refunded": True}}

    fake_client = FakeClient()
    proxy = MCPProxy(
        client=fake_client,
        policy_id="refund-policy",
        policy_version="1",
        policy_text="Approved refunds only.",
        execute_via_gateway=True,
    )
    grant = {
        "grant": {
            "issuer": "approval-service",
            "grant_id": "grant-1",
        },
        "kid": "grant-kid",
        "signature": "signed-grant",
    }
    message = {
        "jsonrpc": "2.0",
        "id": 8,
        "method": "tools/call",
        "params": {
            "name": "refund",
            "arguments": arguments,
            "_meta": {
                "hypostar_conversation": "Process ticket T-1 refund.",
                "hypostar_subject_assertion": "signed-subject-assertion",
                "hypostar_grant": grant,
            },
        },
    }

    response = asyncio.run(proxy.forward_http(message))

    assert response["result"]["structuredContent"]["status"] == "EXECUTED"
    execution_request, assertion = fake_client.execution
    assert execution_request["authorization_grant"] == grant
    assert execution_request["signed_decision_token"] == token.model_dump(mode="json")
    assert execution_request["tool_name"] == "refund"
    assert execution_request["arguments"] == arguments
    assert assertion == "signed-subject-assertion"
