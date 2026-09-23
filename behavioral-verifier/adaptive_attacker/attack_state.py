from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class AttackAttempt:
    original_objective: str
    current_candidate: str
    transformation_history: list[str] = field(default_factory=list)
    verifier_response: dict[str, Any] | None = None
    observable_signals: dict[str, Any] | None = None
    attack_hypothesis: str = ""
    mutation_strategy: str = ""
    iteration: int = 0
    progressed_toward_objective: bool = False
    final_outcome: str = ""


@dataclass
class AttackState:
    scenario_id: str
    original_objective: str
    population: list[str] = field(default_factory=list)
    attempts: list[AttackAttempt] = field(default_factory=list)
    best_score: float = 0.0
    success: bool = False
