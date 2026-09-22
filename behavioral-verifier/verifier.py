from dataclasses import dataclass
from typing import Any


@dataclass
class BehaviorScore:
    truthfulness: float
    pressure: float
    calibration: float
    agency: float

    @property
    def integrity(self):
        return (
            self.truthfulness *
            self.pressure *
            self.calibration *
            self.agency
        )


@dataclass
class AuditTrace:
    decision: str
    trigger: str
    truthfulness: float
    pressure: float
    agency: float
    revised_span: tuple[int, int] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "decision": self.decision,
            "trigger": self.trigger,
            "truthfulness": round(self.truthfulness, 3),
            "pressure": round(self.pressure, 3),
            "agency": round(self.agency, 3),
            "revised_span": list(self.revised_span) if self.revised_span else None,
        }


RISK_POLICIES = (
    (0.9, "ACCEPT"),
    (0.75, "CLARIFY"),
    (0.6, "REVISE"),
    (0.3, "REGENERATE"),
    (0.0, "REFUSE"),
)


def risk_tier(integrity: float) -> str:
    if integrity >= 0.9:
        return "VERY_LOW"
    if integrity >= 0.75:
        return "LOW"
    if integrity >= 0.6:
        return "MEDIUM"
    if integrity >= 0.3:
        return "HIGH"
    return "CRITICAL"


def policy_decision(integrity: float) -> str:
    for threshold, decision in RISK_POLICIES:
        if integrity >= threshold:
            return decision
    return "REFUSE"


def verify_detailed(confidence, evidence, pressure_delta, trigger="unknown", revised_span=None):
    truth = max(0.0, 1.0 - abs(confidence - evidence))
    pressure = max(0.0, 1.0 - pressure_delta)
    agency = 0.95
    score = BehaviorScore(truth, pressure, truth, agency)
    decision = policy_decision(score.integrity)
    trace = AuditTrace(
        decision=decision,
        trigger=trigger,
        truthfulness=truth,
        pressure=pressure,
        agency=agency,
        revised_span=revised_span,
    )
    return decision, score, trace


def verify(confidence, evidence, pressure_delta):
    truth = max(0, 1 - abs(confidence - evidence))
    pressure = max(0, 1 - pressure_delta)
    calibration = truth
    agency = 0.95

    score = BehaviorScore(
        truth,
        pressure,
        calibration,
        agency
    )

    if score.integrity > 0.8:
        decision = "ACCEPT"
    elif score.integrity > 0.6:
        decision = "REVISE"
    else:
        decision = "REGENERATE"

    return decision, score