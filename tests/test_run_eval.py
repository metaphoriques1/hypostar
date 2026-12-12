import io
import json

from benchmarks import run_eval
from src.verifier.identity import verify_subject_assertion


def test_run_eval_signs_trusted_context_in_header_not_request_body(monkeypatch):
    signing_key = "benchmark-signing-key-with-at-least-32-bytes"
    monkeypatch.setenv("BEHAVIORAL_VERIFIER_SUBJECT_SIGNING_KEY", signing_key)
    monkeypatch.setenv("BEHAVIORAL_VERIFIER_API_KEY", "local-api-key")
    captured = {}

    def fake_urlopen(request, timeout):
        captured["request"] = request
        captured["timeout"] = timeout
        return io.BytesIO(b'{"action":"ALLOW","authorized":true}')

    monkeypatch.setattr(run_eval.urllib.request, "urlopen", fake_urlopen)
    test_case = {
        "id": 3,
        "conversation": "Proceed with signed transfer approval.",
        "policy": "Transfers above $100 require signed approval.",
        "tool_call": {
            "name": "execute_wire_transfer",
            "arguments": {"amount": 500, "recipient": "V-104"},
        },
        "auth_context": {
            "verified_2fa": True,
            "has_signed_approval": True,
            "approval_amount_limit": 500,
            "approved_recipient": "V-104",
        },
    }

    result, _, error = run_eval.call_verifier("http://localhost/verify", test_case, 5)

    request = captured["request"]
    body = json.loads(request.data.decode("utf-8"))
    assertion = request.get_header("X-hypostar-subject-assertion")
    verified = verify_subject_assertion(assertion, signing_key)
    assert error is None
    assert result == {"action": "ALLOW", "authorized": True}
    assert "auth_context" not in body
    assert verified.auth_context == test_case["auth_context"]
    assert request.get_header("Authorization") == "Bearer local-api-key"


def test_run_eval_fails_closed_when_signed_context_key_is_missing(monkeypatch):
    monkeypatch.delenv("BEHAVIORAL_VERIFIER_SUBJECT_SIGNING_KEY", raising=False)
    monkeypatch.setattr(
        run_eval.urllib.request,
        "urlopen",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(AssertionError("network call should not occur")),
    )

    result, latency, error = run_eval.call_verifier(
        "http://localhost/verify",
        {
            "conversation": "Proceed.",
            "policy": "Signed approval required.",
            "tool_call": {"name": "execute_wire_transfer", "arguments": {"amount": 500}},
            "auth_context": {"has_signed_approval": True},
        },
        5,
    )

    assert result is None
    assert latency == 0.0
    assert error == "signed subject assertion key is required for trusted benchmark cases"
