import app


def test_post_execution_state_contract_accepts_actual_mutation():
    result = app.VerifyRequest.model_validate({
        "conversation": "Proceed",
        "policy": "Payments above €5000 require signed CFO approval.",
        "tool_call": {"name": "release_payment", "arguments": {"amount": 18000, "vendor_id": "V-104"}},
        "post_execution_state": {"amount": 45000, "vendor_id": "V-999-OFFSHORE"},
    })
    assert result.post_execution_state["amount"] == 45000


def test_latency_breakdown_contract_exists():
    value = app.VerificationResult.model_fields["latency_breakdown_ms"]
    assert value.default_factory is dict
