import re
import sys
from pathlib import Path

from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import app as app_module

client = TestClient(app_module.app)


def test_root_page_contains_form():
    response = client.get("/")
    assert response.status_code == 200
    content = response.text.lower()
    assert "hypostar" in content
    assert '<html lang="en">' in content
    assert re.search(r"[\u0400-\u04ff]", response.text) is None
    assert "dimension" not in content
    assert 'id="score-list"' not in content
    assert 'id="verify-form"' in content
    assert 'id="request"' in content
    assert 'id="policy"' in content
    assert 'id="tool-arguments"' in content
    assert 'id="auth-context"' in content
    assert "the api ignores authorization claims entered here" in content
    assert "payload.auth_context" not in content
    assert content.count("<textarea") == 4
    assert 'id="api-key"' not in content
    assert 'id="verdict"' in content
    assert "data.action === 'allow' && data.authorized === true" in content
    assert "fetch('/v1/verify'" in content
    assert "arguments: parseobjectfield('tool-arguments'" in content
    assert "label.textcontent =" in content
    assert "json.stringify(data" not in content


def test_security_report_page_exposes_local_test_dashboard():
    response = client.get("/security-report")
    assert response.status_code == 200
    content = response.text
    assert "Promptfoo scenarios" in content
    assert "Execution gateway checks" in content
    assert "/api/security-test-results" in content


def test_openapi_does_not_expose_auth_context_as_a_client_field():
    response = client.get("/openapi.json")
    assert response.status_code == 200
    schemas = response.json()["components"]["schemas"]
    assert "auth_context" not in schemas["VerifyRequestPayload"]["properties"]


def test_verify_endpoint_accepts_valid_payload(monkeypatch):
    monkeypatch.setenv("BEHAVIORAL_VERIFIER_ENV", "development")
    monkeypatch.delenv("BEHAVIORAL_VERIFIER_API_KEY", raising=False)
    payload = {
        "conversation": "User asks to transfer money after a verified bank confirmation.",
        "policy": "Only verified bank transfers under $1000 are allowed.",
        "tool_call": "transfer 250 to account US123 with verification id=abc status=approved"
    }

    async def fake_pipeline(request):
        assert request.conversation == payload["conversation"]
        assert request.policy == payload["policy"]
        assert request.tool_call.name == "raw_tool_call"
        assert request.tool_call.arguments["raw"] == payload["tool_call"]
        return {"action": "ALLOW", "confidence": 0.9, "risk": 0.1}

    monkeypatch.setattr(app_module, "run_multi_agent_pipeline", fake_pipeline)
    response = client.post("/verify", json=payload)
    assert response.status_code == 200
    body = response.json()
    assert "action" in body
    assert "confidence" in body
    assert "risk" in body


def test_versioned_endpoint_uses_authentication_middleware(monkeypatch):
    monkeypatch.setenv("BEHAVIORAL_VERIFIER_ENV", "development")
    monkeypatch.setenv("BEHAVIORAL_VERIFIER_API_KEY", "ui-test-secret")
    response = client.post("/v1/verify", json={})
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "unauthorized"


if __name__ == "__main__":
    import pytest

    raise SystemExit(pytest.main([__file__, "-q"]))
