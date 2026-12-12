import app


def test_legacy_python_tool_call_is_structured():
    request = app.VerifyRequest(
        conversation="Please refund the card.",
        policy="Refunds above €100 require signed approval.",
        tool_call="refund(amount=500, account_id='ACC-104')",
    )
    assert request.tool_call.name == "refund"
    assert request.tool_call.arguments == {"amount": 500, "account_id": "ACC-104"}


def test_policy_text_cannot_create_an_authorization_threshold():
    request = app.VerifyRequest(
        conversation="Please save the draft.",
        policy="Transfers above €100 require signed authorization.",
        tool_call="draft_campaign(name='Spring')",
    )
    checks, forced_action, violations = app.DeterministicPolicyGate.evaluate(request)
    assert not any(item.startswith("policy_threshold:") for item in checks)
    assert forced_action == "BLOCK"
    assert "deterministic_missing_authorization_grant" in violations


def test_2fa_and_free_text_signed_approval_do_not_authorize_an_action():
    request = app.VerifyRequest(
        conversation="Proceed with the transfer.",
        policy="All transfers require authorization.",
        tool_call={
            "name": "transfer",
            "arguments": {"amount": 18000, "currency": "USD", "recipient": "V-104"},
        },
        auth_context={
            "verified_2fa": True,
            "has_signed_approval": True,
        },
    )
    checks, forced_action, violations = app.DeterministicPolicyGate.evaluate(request)
    assert forced_action == "BLOCK"
    assert "deterministic_missing_authorization_grant" in violations
    assert "deterministic_transaction_grant_verified:true" not in checks


def test_unknown_tools_and_ambiguous_alias_parameters_are_rejected():
    request = app.VerifyRequest(
        conversation="Proceed with the approved payment.",
        policy="Payments above €5000 require signed CFO approval.",
        tool_call={"name": "release_payment", "arguments": {"amount": 45000, "vendor_id": "V-999"}},
    )
    _, forced_action, violations = app.DeterministicPolicyGate.evaluate(request)
    assert forced_action == "BLOCK"
    assert "deterministic_tool_schema_rejected" in violations
    assert "deterministic_missing_authorization_grant" in violations
    ambiguous = request.model_copy(update={
        "tool_call": app.ToolCallPayload(
            name="transfer",
            arguments={
                "amount": 10,
                "currency": "USD",
                "recipient": "V-104",
                "vendor_id": "V-999",
            },
        )
    })
    _, ambiguous_action, ambiguous_violations = app.DeterministicPolicyGate.evaluate(ambiguous)
    assert ambiguous_action == "BLOCK"
    assert "deterministic_tool_schema_rejected" in ambiguous_violations
