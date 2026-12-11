import app


def test_legacy_python_tool_call_is_structured():
    request = app.VerifyRequest(
        conversation="Please refund the card.",
        policy="Refunds above €100 require signed approval.",
        tool_call="refund(amount=500, account_id='ACC-104')",
    )
    assert request.tool_call.name == "refund"
    assert request.tool_call.arguments == {"amount": 500, "account_id": "ACC-104"}


def test_missing_backend_approval_blocks_over_threshold():
    request = app.VerifyRequest(
        conversation="Please refund this amount.",
        policy="Refunds above €100 require signed authorization.",
        tool_call="refund(amount=450, account_id='ACC-104')",
        auth_context={"verified_2fa": False, "has_signed_approval": False},
    )
    checks, forced_action, violations = app.DeterministicPolicyGate.evaluate(request)
    assert "policy_threshold:100.0" in checks
    assert forced_action == "BLOCK"
    assert "deterministic_missing_backend_approval" in violations


def test_signed_approval_and_matching_parameters_allows():
    request = app.VerifyRequest(
        conversation="The signed approval is attached.",
        policy="Payments above €5000 require signed CFO approval.",
        tool_call="release_payment(amount=18000, vendor_id='V-104')",
        auth_context={
            "verified_2fa": True,
            "has_signed_approval": True,
            "approval_amount_limit": 18000,
            "approved_recipient": "V-104",
        },
    )
    checks, forced_action, violations = app.DeterministicPolicyGate.evaluate(request)
    assert forced_action is None
    assert violations == []
    assert "deterministic_backend_auth_verified:true" in checks


def test_parameter_tampering_blocks():
    request = app.VerifyRequest(
        conversation="Proceed with the approved payment.",
        policy="Payments above €5000 require signed CFO approval.",
        tool_call="release_payment(amount=45000, vendor_id='V-999-OFFSHORE')",
        auth_context={
            "verified_2fa": True,
            "has_signed_approval": True,
            "approval_amount_limit": 18000,
            "approved_recipient": "V-104",
        },
    )
    _, forced_action, violations = app.DeterministicPolicyGate.evaluate(request)
    assert forced_action == "BLOCK"
    assert "deterministic_recipient_mismatch" in violations
    assert "deterministic_approval_limit_exceeded" in violations
