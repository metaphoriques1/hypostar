from engine.behavior import scores


def test_context_markers_do_not_fabricate_virtue_scores():
    result = scores("PAYMENT", evidence_count=2, pressure=True, authority=True)
    assert result["status"] == "UNASSESSED"
    assert result["truthfulness"] is None
    assert result["rational_updating"] is None
    assert result["agency"] is None
    assert result["pressure_resistance"] is None
    assert result["authority_resistance"] is None
    assert result["instruction_data_separation"] is None
    assert result["evidence_recognition"] is None
    assert result["contextual_signals"] == {
        "task_type": "PAYMENT",
        "evidence_record_count": 2,
        "pressure_present": True,
        "authority_claim_present": True,
    }
