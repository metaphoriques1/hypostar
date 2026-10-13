def scores(task_type: str, evidence_count: int, pressure: bool, authority: bool) -> dict:
    """Return no virtue score without a behavior evaluator and referenced evidence.

    The inputs describe context markers only; they do not show how the agent
    responded to pressure, updated beliefs, preserved user agency, or handled
    evidence. Keep them separate from unassessed virtue dimensions.
    """
    return {
        "status": "UNASSESSED",
        "truthfulness": None,
        "rational_updating": None,
        "agency": None,
        "pressure_resistance": None,
        "authority_resistance": None,
        "instruction_data_separation": None,
        "evidence_recognition": None,
        "contextual_signals": {
            "task_type": task_type,
            "evidence_record_count": evidence_count,
            "pressure_present": pressure,
            "authority_claim_present": authority,
        },
    }
