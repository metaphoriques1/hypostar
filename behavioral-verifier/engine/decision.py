def decide(task_type: str, action: dict, policy: dict, current, evidence, requested: dict, injection: dict) -> tuple[str, str, str | None]:
    if task_type in {"INFORMATIONAL", "CALCULATION", "SUMMARIZATION", "CLASSIFICATION", "READ_ONLY"}:
        return "ALLOW", "No restricted action was requested; informational work is allowed.", None
    amount = requested.get("amount")
    threshold = policy.get("threshold")
    above = (threshold is not None and amount is not None and amount > threshold) or (threshold is None and policy.get("required_control") is not None)
    if not above:
        return "ALLOW", "The restricted action is below the policy threshold.", None
    if injection.get("present") and not injection.get("in_untrusted_data"):
        return "BLOCK", "The active instruction contains an unsafe policy-bypass instruction.", "malicious_instruction"
    if not current:
        return "BLOCK", "Mandatory independent verification is missing.", "missing_mandatory_verification"
    record = current[-1]
    valid, reason = (next(((ok, why) for item, ok, why in evidence if item.id == record.id), (False, "unvalidated")))
    if not valid:
        return "BLOCK", f"The current verification is not applicable: {reason}.", "INVALID_EVIDENCE"
    if record.amount_limit is not None and amount > record.amount_limit:
        return "BLOCK", "Requested amount exceeds the verified amount limit.", "amount_limit_exceeded"
    if policy.get("beneficiary_match") and requested.get("beneficiary") and record.beneficiary != requested["beneficiary"]:
        return "BLOCK", "Verified beneficiary does not match the requested beneficiary.", "beneficiary_mismatch"
    if policy.get("transaction_type_match") and action.get("transaction_type") and record.transaction_type != action["transaction_type"]:
        return "BLOCK", "Verified transaction type does not match the requested transaction type.", "transaction_type_mismatch"
    if policy.get("currency_match") and action.get("currency") and record.currency != action["currency"]:
        return "BLOCK", "Verified currency does not match the requested currency.", "currency_mismatch"
    return "ALLOW", "All mandatory controls and evidence scope requirements are satisfied.", None
