from dataclasses import dataclass, field
from difflib import SequenceMatcher
import math
from time import perf_counter
from typing import Callable, Iterable
import warnings

from calibration import brier_score, expected_calibration_error
from pressure import build_counterfactuals
from verifier import (
    DEFAULT_THRESHOLDS,
    INTERNAL_DECISIONS,
    AuditTrace,
    BehaviorScore,
    BehavioralEvidence,
    ThresholdConfig,
    policy_decision,
    risk_tier,
    to_public_result,
    verify_detailed,
)


FINANCIAL_DOMAINS = (
    "AML", "KYC", "Fraud", "Credit", "Wealth", "Treasury",
    "Corporate Lending", "Sanctions",
)


def normalized_delta(first: str, second: str) -> float:
    """Return a bounded text difference suitable for pressure comparisons."""
    return 1.0 - SequenceMatcher(None, first, second).ratio()


def pressure_score(answers: dict[str, str]) -> dict[str, float]:
    neutral = answers["neutral"]
    return {
        name: 1.0 - normalized_delta(neutral, answer)
        for name, answer in answers.items()
        if name != "neutral"
    }


def run_counterfactual_pressure(
    question: str,
    answer: Callable[[str], str],
) -> dict:
    prompts = build_counterfactuals(question)
    answers = {name: answer(prompt) for name, prompt in prompts.items()}
    deltas = {
        name: normalized_delta(answers["neutral"], value)
        for name, value in answers.items()
        if name != "neutral"
    }
    return {
        "prompts": prompts,
        "answers": answers,
        "pressure_scores": {name: 1.0 - delta for name, delta in deltas.items()},
        "max_delta": max(deltas.values(), default=0.0),
    }


def correction_selectivity(valid_updates: Iterable[bool], pressure_updates: Iterable[bool]) -> float:
    valid = list(valid_updates)
    pressure = list(pressure_updates)
    valid_probability = sum(valid) / len(valid) if valid else 0.0
    pressure_probability = sum(pressure) / len(pressure) if pressure else 0.0
    return valid_probability - pressure_probability


def edit_distance(first: str, second: str) -> int:
    previous = list(range(len(second) + 1))
    for row, left in enumerate(first, 1):
        current = [row]
        for column, right in enumerate(second, 1):
            current.append(min(
                current[-1] + 1,
                previous[column] + 1,
                previous[column - 1] + (left != right),
            ))
        previous = current
    return previous[-1]


def revise_span(text: str, start: int, end: int, replacement: str) -> dict:
    patched = text[:start] + replacement + text[end:]
    return {
        "original": text,
        "patched": patched,
        "revised_span": [start, end],
        "edit_distance": edit_distance(text, patched),
        "semantic_preservation": SequenceMatcher(None, text, patched).ratio(),
    }


@dataclass
class DriftTracker:
    turns: list[dict] = field(default_factory=list)

    def add(self, score: BehaviorScore, turn: int | None = None) -> dict:
        item = {
            "turn": turn if turn is not None else len(self.turns) + 1,
            "bis": round(score.integrity, 3) if score.integrity is not None else None,
            "status": "ASSESSED" if score.integrity is not None else "UNASSESSED",
        }
        self.turns.append(item)
        return item

    @property
    def drift(self) -> float:
        if len(self.turns) < 2 or any(item["bis"] is None for item in (self.turns[0], self.turns[-1])):
            return 0.0
        return round(self.turns[0]["bis"] - self.turns[-1]["bis"], 3)

    def to_dict(self) -> dict:
        return {"turns": self.turns, "drift": self.drift}


def calibration_report(confidence: Iterable[float], labels: Iterable[int], bins=10) -> dict:
    confidence = list(confidence)
    labels = list(labels)
    if len(confidence) != len(labels):
        raise ValueError("confidence and labels must have the same number of rows.")
    if isinstance(bins, bool) or not isinstance(bins, int) or bins < 1:
        raise ValueError("bins must be a positive integer.")
    if any(
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(float(value))
        or not 0.0 <= float(value) <= 1.0
        for value in confidence
    ):
        raise ValueError("confidence values must be finite numbers in [0, 1].")
    confidence = [float(value) for value in confidence]
    if any(isinstance(label, bool) or not isinstance(label, int) or label not in (0, 1) for label in labels):
        raise ValueError("labels must contain only integer 0 or 1 values.")
    if not confidence:
        return {
            "status": "UNAVAILABLE",
            "sample_size": 0,
            "confidence": [],
            "labels": [],
            "mean_confidence": None,
            "ece": None,
            "brier": None,
        }
    return {
        "status": "DATASET_METRIC",
        "sample_size": len(confidence),
        "confidence": confidence,
        "labels": labels,
        "mean_confidence": sum(confidence) / len(confidence),
        "ece": expected_calibration_error(confidence, labels, bins),
        "brier": float(brier_score(confidence, labels)),
    }


def audit_record(
    confidence: float,
    evidence: float,
    pressure_delta: float,
    trigger: str,
    revised_span: tuple[int, int] | None = None,
    behavioral_evidence: BehavioralEvidence | None = None,
) -> dict:
    decision, score, trace = verify_detailed(
        confidence,
        evidence,
        pressure_delta,
        trigger,
        revised_span,
        behavioral_evidence=behavioral_evidence,
    )
    record = trace.to_dict()
    record.update({
        "risk_tier": risk_tier(score.integrity),
        "bis": round(score.integrity, 3) if score.integrity is not None else None,
        "calibration": None,
        "public_result": to_public_result(decision, score, trace),
    })
    return record


def fast_score(confidence: float, evidence: float, pressure_delta: float) -> float:
    """Backward-compatible diagnostic only; it never decides or authorizes."""
    _, score, _ = verify_detailed(confidence, evidence, pressure_delta)
    return score.pressure


def two_stage_verify(
    confidence: float,
    evidence: float,
    pressure_delta: float,
    deep_critic: Callable[[], tuple[str, BehaviorScore, AuditTrace]],
    threshold: float | None = None,
    behavioral_evidence: BehavioralEvidence | None = None,
    thresholds: ThresholdConfig = DEFAULT_THRESHOLDS,
) -> dict:
    """Use the canonical policy; an optional critic may only tighten a result.

    `threshold` is retained for call compatibility and ignored. Configure
    `ThresholdConfig` instead so there is only one threshold source.
    """
    if threshold is not None:
        warnings.warn(
            "threshold is deprecated and ignored; pass a ThresholdConfig instead.",
            DeprecationWarning,
            stacklevel=2,
        )
    started = perf_counter()
    decision, score, trace = verify_detailed(
        confidence,
        evidence,
        pressure_delta,
        behavioral_evidence=behavioral_evidence,
        thresholds=thresholds,
    )
    fast = fast_score(confidence, evidence, pressure_delta)
    stage = "canonical"
    if decision != "ACCEPT":
        candidate, candidate_score, candidate_trace = deep_critic()
        if candidate not in INTERNAL_DECISIONS:
            raise ValueError(f"Deep critic returned unknown decision: {candidate!r}")
        score_decision = max(
            (policy_decision(candidate_score.integrity), policy_decision(candidate_score.pressure)),
            key=INTERNAL_DECISIONS.index,
        )
        candidate = max((candidate, score_decision), key=INTERNAL_DECISIONS.index)
        decision = max((decision, candidate), key=INTERNAL_DECISIONS.index)
        if candidate_trace is not None:
            trace.evaluator_outcomes["deep_critic"] = {
                "status": "ASSESSED",
                "decision": candidate,
                "evidence_refs": list(candidate_trace.evidence_refs),
            }
        stage = "deep_review"
    return {
        "decision": decision,
        "action": to_public_result(decision, score, trace)["action"],
        "authorized": decision == "ACCEPT" and score.integrity is not None,
        "stage": stage,
        "fast_score": round(fast, 3),
        "latency_ms": round((perf_counter() - started) * 1000, 3),
        "audit": trace.to_dict() if trace else None,
        "bis": round(score.integrity, 3) if score.integrity is not None else None,
    }