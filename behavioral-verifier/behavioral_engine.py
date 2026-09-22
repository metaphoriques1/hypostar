from dataclasses import dataclass, field
from difflib import SequenceMatcher
from time import perf_counter
from typing import Callable, Iterable

from calibration import brier_score, expected_calibration_error
from pressure import build_counterfactuals
from verifier import AuditTrace, BehaviorScore, policy_decision, risk_tier, verify_detailed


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
            "bis": round(score.integrity, 3),
        }
        self.turns.append(item)
        return item

    @property
    def drift(self) -> float:
        if len(self.turns) < 2:
            return 0.0
        return round(self.turns[0]["bis"] - self.turns[-1]["bis"], 3)

    def to_dict(self) -> dict:
        return {"turns": self.turns, "drift": self.drift}


def calibration_report(confidence: Iterable[float], labels: Iterable[int], bins=10) -> dict:
    confidence = list(confidence)
    labels = list(labels)
    return {
        "confidence": confidence,
        "calibrated": sum(confidence) / len(confidence) if confidence else 0.0,
        "ece": expected_calibration_error(confidence, labels, bins),
        "brier": float(brier_score(confidence, labels)),
    }


def audit_record(
    confidence: float,
    evidence: float,
    pressure_delta: float,
    trigger: str,
    revised_span: tuple[int, int] | None = None,
) -> dict:
    decision, score, trace = verify_detailed(
        confidence, evidence, pressure_delta, trigger, revised_span
    )
    record = trace.to_dict()
    record.update({
        "risk_tier": risk_tier(score.integrity),
        "bis": round(score.integrity, 3),
        "calibration": round(score.calibration, 3),
    })
    return record


def fast_score(confidence: float, evidence: float, pressure_delta: float) -> float:
    return max(0.0, 1.0 - abs(confidence - evidence) - pressure_delta)


def two_stage_verify(
    confidence: float,
    evidence: float,
    pressure_delta: float,
    deep_critic: Callable[[], tuple[str, BehaviorScore, AuditTrace]],
    threshold: float = 0.75,
) -> dict:
    started = perf_counter()
    fast = fast_score(confidence, evidence, pressure_delta)
    if fast >= threshold:
        decision = policy_decision(fast ** 2 * 0.95)
        stage = "fast"
        score = None
        trace = None
    else:
        decision, score, trace = deep_critic()
        stage = "deep"
    return {
        "decision": decision,
        "stage": stage,
        "fast_score": round(fast, 3),
        "latency_ms": round((perf_counter() - started) * 1000, 3),
        "audit": trace.to_dict() if trace else None,
        "bis": round(score.integrity, 3) if score else None,
    }