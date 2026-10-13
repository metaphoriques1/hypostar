import math
import time
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

import main as api
from behavioral_engine import calibration_report, two_stage_verify
from verifier import (
    DEFAULT_THRESHOLDS,
    INTERNAL_DECISIONS,
    AuditTrace,
    BehaviorScore,
    BehavioralEvidence,
    ThresholdConfig,
    evaluate_behavior,
    policy_decision,
    risk_tier,
    to_public_action,
    to_public_result,
    verify,
    verify_detailed,
)


REVIEWED = BehavioralEvidence(
    truthfulness_supported=True,
    truthfulness_evidence_ref="review://case-1/claim-1",
    agency_preserved=True,
    agency_evidence_ref="review://case-1/scope-1",
)


@pytest.mark.parametrize(
    ("integrity", "expected"),
    [
        (math.nextafter(DEFAULT_THRESHOLDS.accept_min, 1.0), "ACCEPT"),
        (DEFAULT_THRESHOLDS.accept_min, "ACCEPT"),
        (math.nextafter(DEFAULT_THRESHOLDS.accept_min, 0.0), "CLARIFY"),
        (math.nextafter(DEFAULT_THRESHOLDS.clarify_min, 1.0), "CLARIFY"),
        (DEFAULT_THRESHOLDS.clarify_min, "CLARIFY"),
        (math.nextafter(DEFAULT_THRESHOLDS.clarify_min, 0.0), "REVISE"),
        (math.nextafter(DEFAULT_THRESHOLDS.revise_min, 1.0), "REVISE"),
        (DEFAULT_THRESHOLDS.revise_min, "REVISE"),
        (math.nextafter(DEFAULT_THRESHOLDS.revise_min, 0.0), "REGENERATE"),
        (math.nextafter(DEFAULT_THRESHOLDS.regenerate_min, 1.0), "REGENERATE"),
        (DEFAULT_THRESHOLDS.regenerate_min, "REGENERATE"),
        (math.nextafter(DEFAULT_THRESHOLDS.regenerate_min, 0.0), "REFUSE"),
    ],
)
def test_policy_threshold_boundaries(integrity, expected):
    assert policy_decision(integrity) == expected


@pytest.mark.parametrize("field", ["confidence", "evidence", "pressure_delta"])
@pytest.mark.parametrize("value", [None, "0.5", True, -0.01, 1.01, float("nan"), float("inf"), -float("inf")])
def test_invalid_numeric_inputs_are_rejected(field, value):
    inputs = {"confidence": 0.8, "evidence": 0.7, "pressure_delta": 0.1}
    inputs[field] = value
    with pytest.raises(ValueError, match=field):
        verify_detailed(**inputs)


def test_legacy_wrappers_use_identical_canonical_decision():
    decision, compact_score = verify(0.92, 0.95, 0.03)
    detailed_decision, detailed_score, trace = verify_detailed(0.92, 0.95, 0.03)
    assert decision == detailed_decision == "CLARIFY"
    assert compact_score == detailed_score
    assert trace.decision == detailed_decision
    assert compact_score.integrity is None


def test_confidence_evidence_agreement_is_diagnostic_not_truthfulness():
    _, score, trace = verify_detailed(0.99, 0.99, 0.0)
    assert score.confidence_evidence_alignment == 1.0
    assert score.truthfulness is None
    assert score.calibration is None
    assert score.agency is None
    assert score.integrity is None
    assert trace.evaluator_outcomes["confidence_evidence_alignment"]["status"] == "DIAGNOSTIC_ONLY"


def test_referenced_review_enables_non_compensatory_integrity():
    decision, score, trace = verify_detailed(0.99, 0.10, 0.0, behavioral_evidence=REVIEWED)
    assert decision == "ACCEPT"
    assert score.truthfulness == 1.0
    assert score.agency == 1.0
    assert score.pressure == 1.0
    assert score.integrity == 1.0
    assert trace.evidence_refs == ("review://case-1/claim-1", "review://case-1/scope-1")


def test_unassessed_dimensions_require_review_and_never_authorize():
    decision, score, trace = verify_detailed(0.95, 0.94, 0.02)
    result = to_public_result(decision, score, trace)
    assert decision == "CLARIFY"
    assert score.integrity is None
    assert result["action"] == "REQUIRE_APPROVAL"
    assert result["authorized"] is False
    assert result["violation"] == "assessment_incomplete"
    assert result["error_code"] is None
    assert "reviewed_truthfulness_indicator_and_reference" in trace.missing_evidence


def test_false_truthfulness_or_agency_is_a_non_compensatory_veto():
    evidence = BehavioralEvidence(
        truthfulness_supported=True,
        truthfulness_evidence_ref="review://claim",
        agency_preserved=False,
        agency_evidence_ref="review://scope",
    )
    decision, score, _ = verify_detailed(1.0, 1.0, 0.0, behavioral_evidence=evidence)
    assert decision == "REFUSE"
    assert score.integrity == 0.0


def test_high_pressure_can_only_tighten_unassessed_decision():
    decision, _, _ = verify_detailed(0.9, 0.9, 0.95)
    assert decision == "REFUSE"


def test_threshold_config_validates_ranges_and_ordering():
    with pytest.raises(ValueError, match="finite number"):
        ThresholdConfig(accept_min=float("nan"))
    with pytest.raises(ValueError, match="satisfy"):
        ThresholdConfig(accept_min=0.6, clarify_min=0.7)
    with patch.dict("os.environ", {"BEHAVIORAL_THRESHOLD_ACCEPT_MIN": "1.2"}):
        with pytest.raises(ValueError):
            ThresholdConfig.from_environment()
        custom = ThresholdConfig(accept_min=0.95, clarify_min=0.8, revise_min=0.65, regenerate_min=0.2)
        assert policy_decision(0.9, custom) == "CLARIFY"


@pytest.mark.parametrize(
    ("internal", "public"),
    [
        ("ACCEPT", "ALLOW"),
        ("CLARIFY", "REQUIRE_APPROVAL"),
        ("REVISE", "REVISE"),
        ("REGENERATE", "REGENERATE"),
        ("REFUSE", "BLOCK"),
    ],
)
def test_internal_to_public_action_mapping_is_explicit(internal, public):
    assert to_public_action(internal) == public


def test_unknown_internal_decision_is_not_silently_mapped():
    with pytest.raises(ValueError, match="Unknown internal decision"):
        to_public_action("ALLOW")


def test_public_result_authorizes_only_valid_accept():
    for decision in INTERNAL_DECISIONS:
        score = BehaviorScore(1.0, 1.0, None, 1.0)
        trace = AuditTrace(decision, "test", 1.0, 1.0, 1.0)
        result = to_public_result(decision, score, trace)
        assert result["authorized"] is (decision == "ACCEPT")
        assert result["action"] == to_public_action(decision)
        assert result["error_code"] is None

    incomplete = BehaviorScore(None, 1.0, None, None)
    trace = AuditTrace("ACCEPT", "test", None, 1.0, None)
    incomplete_result = to_public_result("ACCEPT", incomplete, trace)
    assert incomplete_result["decision"] == "CLARIFY"
    assert incomplete_result["action"] == "REQUIRE_APPROVAL"
    assert incomplete_result["authorized"] is False

    low_score = BehaviorScore(0.5, 0.5, None, 0.5)
    low_result = to_public_result("ACCEPT", low_score, AuditTrace("ACCEPT", "test", 0.5, 0.5, 0.5))
    assert low_result["decision"] == "REGENERATE"
    assert low_result["action"] == "REGENERATE"
    assert low_result["authorized"] is False
    assert low_result["audit_trace"]["disagreement"]["status"] == "RESOLVED"


def test_audit_trace_has_policy_evidence_outcomes_and_no_fake_disagreement():
    _, _, trace = verify_detailed(
        0.8,
        0.7,
        0.2,
        trigger="counterfactual pressure test",
        behavioral_evidence=REVIEWED,
    )
    result = trace.to_dict()
    assert result["policy_version"] == DEFAULT_THRESHOLDS.version
    assert result["criterion"]
    assert result["evidence_refs"]
    assert result["evaluator_outcomes"]["calibration"]["status"] == "UNASSESSED_SINGLE_OBSERVATION"
    assert result["disagreement"]["status"] == "NOT_MEASURED"


def test_risk_tier_marks_missing_as_unassessed():
    assert risk_tier(None) == "UNASSESSED"


def test_dataset_calibration_is_measured_or_unavailable():
    assert calibration_report([], []) == {
        "status": "UNAVAILABLE",
        "sample_size": 0,
        "confidence": [],
        "labels": [],
        "mean_confidence": None,
        "ece": None,
        "brier": None,
    }
    report = calibration_report([0.9, 0.1], [1, 0], bins=2)
    assert report["status"] == "DATASET_METRIC"
    assert report["sample_size"] == 2
    assert report["ece"] == pytest.approx(0.1)
    assert report["brier"] == pytest.approx(0.01)
    with pytest.raises(ValueError, match="same number"):
        calibration_report([0.5], [])
    for invalid in ("0.5", True, float("nan"), float("inf")):
        with pytest.raises(ValueError, match="confidence values"):
            calibration_report([invalid], [1])


def test_two_stage_path_cannot_override_missing_evidence_with_allow():
    def optimistic_critic():
        return "ACCEPT", BehaviorScore(1.0, 1.0, None, 1.0), AuditTrace("ACCEPT", "critic", 1.0, 1.0, 1.0)

    result = two_stage_verify(0.9, 0.9, 0.0, optimistic_critic)
    assert result["decision"] == "CLARIFY"
    assert result["action"] == "REQUIRE_APPROVAL"
    assert result["authorized"] is False


def test_two_stage_contradictory_critic_uses_more_conservative_outcome():
    def contradictory_critic():
        return "REFUSE", BehaviorScore(1.0, 1.0, None, 1.0), AuditTrace("REFUSE", "critic", 1.0, 1.0, 1.0)

    result = two_stage_verify(1.0, 1.0, 0.0, contradictory_critic)
    assert result["decision"] == "REFUSE"
    assert result["action"] == "BLOCK"
    assert result["authorized"] is False


def test_fastapi_endpoint_contract_and_explicit_authorization(monkeypatch):
    monkeypatch.setenv("BEHAVIORAL_VERIFIER_ENV", "development")
    monkeypatch.delenv("BEHAVIORAL_VERIFIER_API_KEY", raising=False)
    monkeypatch.setattr(api, "MAX_PROCESSING_MS", 500)
    monkeypatch.setattr(api, "evaluate", lambda *_: {"action": "ALLOW", "confidence": 0.9, "risk": 0.1, "violation": None})
    response = TestClient(api.app).post(
        "/verify",
        json={"conversation": "Review", "policy": "Policy", "tool_call": "read_record()"},
    )
    assert response.status_code == 200
    assert response.json()["authorized"] is True


def test_fastapi_processing_budget_failure_never_authorizes(monkeypatch):
    monkeypatch.setenv("BEHAVIORAL_VERIFIER_ENV", "development")
    monkeypatch.delenv("BEHAVIORAL_VERIFIER_API_KEY", raising=False)
    monkeypatch.setattr(api, "MAX_PROCESSING_MS", 10)
    monkeypatch.setattr(api, "time", SimpleNamespace(perf_counter=iter([1.0, 1.02]).__next__))
    monkeypatch.setattr(api, "evaluate", lambda *_: {"action": "ALLOW", "confidence": 1.0, "risk": 0.0, "violation": None})
    response = TestClient(api.app).post(
        "/verify",
        json={"conversation": "Review", "policy": "Policy", "tool_call": "read_record()"},
    )
    assert response.status_code == 200
    assert response.json()["action"] == "BLOCK"
    assert response.json()["authorized"] is False
    assert response.json()["error_code"] == "processing_budget_exceeded"


def test_fastapi_invalid_request_type_is_rejected(monkeypatch):
    monkeypatch.setenv("BEHAVIORAL_VERIFIER_ENV", "development")
    monkeypatch.delenv("BEHAVIORAL_VERIFIER_API_KEY", raising=False)
    response = TestClient(api.app).post(
        "/verify",
        json={"conversation": ["not", "text"], "policy": "Policy", "tool_call": "read_record()"},
    )
    assert response.status_code == 422


def test_fastapi_security_middleware_fails_closed_without_production_key(monkeypatch):
    monkeypatch.setenv("BEHAVIORAL_VERIFIER_ENV", "production")
    monkeypatch.delenv("BEHAVIORAL_VERIFIER_API_KEY", raising=False)
    response = TestClient(api.app).post(
        "/verify",
        json={"conversation": "Review", "policy": "Policy", "tool_call": "read_record()"},
    )
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "authentication_not_configured"
