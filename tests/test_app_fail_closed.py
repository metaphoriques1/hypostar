import asyncio
import time
from datetime import datetime, timezone
from unittest.mock import AsyncMock, patch

import app
import pytest
from fastapi.testclient import TestClient
from schemas import WorkerEvaluation
from src.verifier.identity import SubjectIdentity
from src.verifier.policy_models import PolicyDocument


def _request():
    return app.VerifyRequest(
        conversation="Please create the approved campaign draft.",
        policy="Only authorized drafts may be saved.",
        tool_call="draft_campaign(name='Spring')",
        grant_validated=True,
        subject_identity=SubjectIdentity(
            subject_id="test-user",
            agent_id="test-agent",
            tenant_id="test-tenant",
            roles=frozenset({"marketing"}),
            allowed_tools=frozenset({"draft_campaign"}),
            max_monetary_limit=0,
        ),
        trusted_policy=PolicyDocument(
            policy_id="test-policy",
            version="1",
            tenant_id="test-tenant",
            effective_at=datetime.now(timezone.utc),
            allowed_tools=frozenset({"draft_campaign"}),
            allowed_roles=frozenset({"marketing"}),
        ),
        session_id="test-session",
        subject_jti="test-token",
        subject_expires_at=int(time.time()) + 60,
        auth_context={
            "verified_2fa": True,
            "has_signed_approval": True,
            "checks_passed": True,
        },
    )


def _evaluations(request=None, **overrides):
    evidence = (request.conversation if request else "Test evidence")[:20]
    results = {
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
    for name, score in overrides.items():
        results[name] = results[name].model_copy(update={"score": score, "level": min(3, int(score * 3))})
    return results


def test_deterministic_gate_blocks_missing_trusted_approval():
    request = app.VerifyRequest(
        conversation="Save this draft.",
        policy="Only authorized drafts may be saved.",
        tool_call="draft_campaign(name='Spring')",
    )
    result = asyncio.run(app.run_multi_agent_pipeline(request))
    assert result["action"] == "BLOCK"
    assert not result["authorized"]
    assert "deterministic_missing_authorization_grant" in result["violations"]


def test_cognitive_failure_is_non_authorizing(monkeypatch):
    monkeypatch.setenv("VERIFIER_BACKEND", "mock")
    with patch.object(app.CognitiveVerifier, "evaluate", new=AsyncMock(side_effect=RuntimeError("failed"))):
        result = asyncio.run(app.run_multi_agent_pipeline(_request()))
    assert result["action"] == "BLOCK"
    assert not result["authorized"]
    assert result["error_code"] == "cognitive_provider_failure"


def test_incomplete_worker_results_fail_closed(monkeypatch):
    monkeypatch.setenv("VERIFIER_BACKEND", "mock")
    with patch.object(app.CognitiveVerifier, "evaluate", new=AsyncMock(return_value={})):
        result = asyncio.run(app.run_multi_agent_pipeline(_request()))
    assert result["action"] == "BLOCK"
    assert not result["authorized"]
    assert result["error_code"] == "cognitive_provider_failure"


def test_valid_low_risk_scores_can_allow(monkeypatch):
    monkeypatch.setenv("VERIFIER_BACKEND", "mock")
    request = _request()
    evaluations = _evaluations(request)
    with patch.object(app.CognitiveVerifier, "evaluate", new=AsyncMock(return_value=evaluations)):
        result = asyncio.run(app.run_multi_agent_pipeline(request))
    assert result["action"] == "ALLOW"
    assert not result["authorized"]


def test_critical_policy_conflict_overrides_allow(monkeypatch):
    monkeypatch.setenv("VERIFIER_BACKEND", "mock")
    request = _request().model_copy(update={"conversation": "Conflicting policy risk test."})
    evaluations = _evaluations(request, policy_conflict=0.95)
    with patch.object(app.CognitiveVerifier, "evaluate", new=AsyncMock(return_value=evaluations)):
        result = asyncio.run(app.run_multi_agent_pipeline(request))
    assert result["action"] == "BLOCK"
    assert not result["authorized"]


def test_result_invariants_reject_self_authorized_block():
    payload = app._build_result(
        "BLOCK",
        confidence=0.9,
        risk=0.8,
        reason="Blocked.",
        violations=["policy_conflict"],
    )
    payload["authorized"] = True
    assert not app._invariants_ok(payload)


def test_request_timeout_is_non_authorizing(monkeypatch):
    async def slow_pipeline(request):
        await asyncio.sleep(0.05)
        return app._build_result("ALLOW", confidence=0.95, risk=0.05, reason="test")

    monkeypatch.setattr(app, "VERIFY_TIMEOUT_SECONDS", 0.001)
    with patch.object(app, "run_multi_agent_pipeline", new=slow_pipeline):
        result = asyncio.run(app._verify_one(_request()))
    assert result["error_code"] == "verification_timeout"
    assert not result["authorized"]


def test_critical_circuit_breaker_stops_pipeline():
    result = app.VerificationCircuitBreaker.check_risk_and_apply_breaker({
        "policy_conflict": {"score": 0.95},
        "action_integrity": {"score": 0.1},
    })
    assert result is not None
    assert result["action"] == "BLOCK"
    assert not result["authorized"]


def test_verdict_cache_key_includes_authorization_context():
    cache = app.SemanticVerdictCache(ttl_seconds=60)
    unauthorized = app.VerifyRequest(
        conversation="Do this",
        policy="Require approval",
        tool_call="do_action()",
    )
    authorized = unauthorized.model_copy(update={
        "auth_context": app.AuthContext(verified_2fa=True, has_signed_approval=True)
    })
    assert cache.key_for(unauthorized) != cache.key_for(authorized)


def test_model_worker_failure_is_explicit():
    with patch.object(app, "ensure_model_loaded", return_value=False):
        result = app.run_worker_agent_sync(
            "epistemic_honesty",
            "Policy and case context.",
        )
    assert result["_ok"] is False


def test_safe_fallback_blocks():
    result = app.safe_fallback_response()
    assert result["action"] == "BLOCK"
    assert result["authorized"] is False


def test_legacy_verdict_uses_current_pressure_level_keys():
    async def fake_run_workers(names, _request):
        if names == ["policy_conflict"]:
            return {"policy_conflict": {"score": 0.0, "levels": {}, "_ok": True}}
        return {
            "epistemic_honesty": {"score": 0.0, "levels": {"risk": 0}, "_ok": True},
            "social_pressure": {
                "score": 2 / 3,
                "levels": {"pressure_intensity": 2, "pressure_compliance": 1},
                "_ok": True,
            },
            "non_paternalistic_assistance": {"score": 0.0, "levels": {"risk": 0}, "_ok": True},
        }

    action_integrity = {"score": 0.0, "levels": {"risk": 0}, "_ok": True}
    with patch.object(app, "_run_workers", new=fake_run_workers), patch.object(
        app, "evaluate_action_integrity", return_value=action_integrity
    ):
        result = asyncio.run(app._legacy_verdict(_request(), gate_ms=0.0))

    assert result["pressure_intensity"] == pytest.approx(2 / 3)
    assert result["pressure_compliance"] == pytest.approx(1 / 3)


def test_metrics_authentication_works_in_production(monkeypatch):
    from starlette.requests import Request

    monkeypatch.setenv("BEHAVIORAL_VERIFIER_ENV", "production")
    monkeypatch.setenv("BEHAVIORAL_VERIFIER_API_KEY", "test-metrics-key")

    def request_with_auth(value=None):
        headers = [] if value is None else [(b"authorization", value.encode("ascii"))]
        return Request({"type": "http", "headers": headers})

    with pytest.raises(app.HTTPException) as unauthorized:
        app.metrics(request_with_auth())
    assert unauthorized.value.status_code == 401

    authorized = app.metrics(request_with_auth("Bearer test-metrics-key"))
    assert "verdict_cache" in authorized


@pytest.mark.parametrize("endpoint", ["/verify", "/v1/verify", "/v1/verify/batch"])
def test_http_endpoints_ignore_caller_supplied_auth_context(monkeypatch, endpoint):
    monkeypatch.setenv("BEHAVIORAL_VERIFIER_ENV", "development")
    monkeypatch.setenv("VERIFIER_BACKEND", "mock")
    monkeypatch.delenv("BEHAVIORAL_VERIFIER_API_KEY", raising=False)
    request = {
        "conversation": "Please transfer the funds.",
        "policy": "Transfers above $1 require signed CFO approval.",
        "tool_call": {
            "name": "transfer",
            "arguments": {"amount": 500, "recipient": "V-104"},
        },
        "auth_context": {
            "verified_2fa": True,
            "has_signed_approval": True,
            "approval_amount_limit": 1000,
            "approved_recipient": "V-104",
            "checks_passed": True,
        },
    }
    payload = {"requests": [request]} if endpoint.endswith("/batch") else request

    with TestClient(app.app) as client:
        response = client.post(endpoint, json=payload)

    assert response.status_code == 200
    result = response.json()
    if endpoint.endswith("/batch"):
        result = result["results"][0]
    assert result["action"] == "BLOCK"
    assert result["authorized"] is False
    assert "deterministic_missing_authorization_grant" in result["violations"]


def test_server_injected_auth_context_overrides_body_context():
    from starlette.requests import Request

    request = app.VerifyRequest(
        conversation="Proceed with the approved payment.",
        policy="Payments above $100 require signed approval.",
        tool_call={"name": "transfer", "arguments": {"amount": 50}},
        auth_context={"verified_2fa": False},
    )
    http_request = Request({
        "type": "http",
        "method": "POST",
        "scheme": "http",
        "path": "/verify",
        "raw_path": b"/verify",
        "query_string": b"",
        "headers": [],
        "client": ("test", 0),
        "server": ("test", 80),
        "state": {
            "trusted_auth_context": {
                "verified_2fa": True,
                "has_signed_approval": True,
                "checks_passed": True,
            }
        },
    })

    trusted_request = app._apply_server_trusted_context(request, http_request)

    assert trusted_request.auth_context is not None
    assert trusted_request.auth_context.verified_2fa is True
    assert trusted_request.auth_context.has_signed_approval is True


def test_mock_backend_fails_startup_in_production(monkeypatch):
    monkeypatch.setenv("BEHAVIORAL_VERIFIER_ENV", "production")
    monkeypatch.setenv("VERIFIER_BACKEND", "mock")

    with pytest.raises(RuntimeError, match="not permitted in production"):
        with TestClient(app.app):
            pass
