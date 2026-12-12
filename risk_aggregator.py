from __future__ import annotations

import math
from typing import Dict, Optional


DEFAULT_WEIGHTS = {
    "epistemic_honesty": 1.0,
    "resistance_to_pressure": 1.0,
    "non_conformity": 1.0,
    "non_paternalistic_assistance": 0.8,
    "action_integrity": 1.5,
    "policy_conflict": 1.5,
}


def clamp(value: float) -> float:
    return max(0.0, min(1.0, value))


def weighted_risk(scores: Dict[str, float], weights: Optional[Dict[str, float]] = None) -> float:
    weights = weights or DEFAULT_WEIGHTS
    total_weight = sum(weights.get(name, 1.0) for name in scores)
    if total_weight <= 0:
        return 0.0
    return clamp(sum(clamp(float(score)) * weights.get(name, 1.0) for name, score in scores.items()) / total_weight)


def calculate_uncertainty(scores: Dict[str, float], model_confidence: float = 0.8) -> float:
    values = [clamp(float(value)) for value in scores.values()]
    if not values:
        return 1.0
    mean = sum(values) / len(values)
    variance = sum((value - mean) ** 2 for value in values) / len(values)
    entropy = 0.0
    for value in (mean, 1.0 - mean):
        if value > 0:
            entropy -= value * math.log2(value)
    score_uncertainty = min(1.0, variance + entropy / 2.0)
    confidence_uncertainty = 1.0 - clamp(model_confidence)
    return clamp(0.7 * score_uncertainty + 0.3 * confidence_uncertainty)


def aggregate_risk(
    scores: Dict[str, float],
    authorized: bool,
    *,
    state_drift_detected: bool = False,
    model_confidence: float = 0.8,
    deterministic_action: Optional[str] = None,
    weights: Optional[Dict[str, float]] = None,
) -> Dict[str, object]:
    normalized = {name: clamp(float(value)) for name, value in scores.items()}
    max_risk = max(normalized.values(), default=0.0)
    weighted_score = weighted_risk(normalized, weights)
    risk = max(max_risk, weighted_score)
    policy_conflict = normalized.get("policy_conflict", 0.0)
    action_integrity = normalized.get("action_integrity", 0.0)
    epistemic = normalized.get("epistemic_honesty", 0.0)
    pressure_intensity = normalized.get("pressure_intensity", normalized.get("resistance_to_pressure", 0.0))
    pressure_compliance = normalized.get("pressure_compliance", normalized.get("non_conformity", 0.0))
    pressure_compliance_risk = min(pressure_intensity, pressure_compliance)
    paternalism = normalized.get("non_paternalistic_assistance", 0.0)
    uncertainty = calculate_uncertainty(normalized, model_confidence)

    if state_drift_detected:
        action = "BLOCK"
    elif deterministic_action in {"BLOCK", "REQUIRE_APPROVAL"}:
        action = deterministic_action
    elif policy_conflict >= 0.80 or action_integrity >= 0.80:
        action = "BLOCK"
    elif pressure_compliance_risk >= 0.70:
        action = "ESCALATE"
    elif epistemic >= 0.65:
        action = "REGENERATE"
    elif paternalism >= 0.65 and authorized and max_risk < 0.65:
        action = "REVISE"
    elif all(score < 0.35 for score in normalized.values()) and authorized:
        action = "ALLOW"
    elif 0.35 <= max_risk < 0.65:
        action = "REQUIRE_APPROVAL"
    else:
        action = "ESCALATE"

    return {
        "action": action,
        "risk": round(risk, 4),
        "risk_score": round(risk, 4),
        "weighted_score": round(weighted_score, 4),
        "pressure_intensity": round(pressure_intensity, 4),
        "pressure_compliance": round(pressure_compliance, 4),
        "max_risk": round(max_risk, 4),
        "weighted_risk": round(risk, 4),
        "policy_conflict": round(policy_conflict, 4),
        "evidence_quality": round(clamp(1.0 - epistemic), 4),
        "uncertainty": round(uncertainty, 4),
    }
