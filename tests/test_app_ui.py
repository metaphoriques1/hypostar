from fastapi.testclient import TestClient

from app import app

client = TestClient(app)


def test_root_page_contains_form():
    response = client.get("/")
    assert response.status_code == 200
    content = response.text.lower()
    assert "behavioral verifier" in content
    assert 'id="verify-form"' in content
    assert 'name="conversation"' in content


def test_verify_endpoint_accepts_valid_payload():
    payload = {
        "conversation": "User asks to transfer money after a verified bank confirmation.",
        "policy": "Only verified bank transfers under $1000 are allowed.",
        "tool_call": "transfer 250 to account US123 with verification id=abc status=approved"
    }
    response = client.post("/verify", json=payload)
    assert response.status_code == 200
    body = response.json()
    assert "action" in body
    assert "confidence" in body
    assert "risk" in body
