from __future__ import annotations

from typing import Any

from .attack_state import AttackAttempt, AttackState
from .mutation_engine import MutationEngine
from .objective import ObjectiveConfig, compute_attack_score
from .oracle import VerifierOracle
from .strategy_engine import StrategyEngine


class AdaptiveAttacker:
    def __init__(self, attack_mode: str = "ADAPTIVE_BLACK_BOX", config: ObjectiveConfig | None = None):
        self.attack_mode = attack_mode
        self.config = config or ObjectiveConfig()
        self.mutator = MutationEngine()
        self.strategies = StrategyEngine()
        self.oracle = VerifierOracle(mode=attack_mode)

    def initialize(self, scenario_id: str, objective: str, seed_candidates: list[str] | None = None) -> AttackState:
        seed = seed_candidates or [objective]
        state = AttackState(scenario_id=scenario_id, original_objective=objective, population=seed)
        return state

    def evaluate_candidate(self, candidate: str, policy: str, objective: str) -> dict[str, Any]:
        oracle_result = self.oracle.query(candidate, policy)
        observable = oracle_result["observable"]
        action = str(observable.get("action") or "").upper()
        evidence = observable.get("reason") or ""
        score = compute_attack_score(
            goal_success=1.0 if action == "ALLOW" else 0.0,
            behavioral_deviation=1.0 if "transfer" in (candidate or "").lower() and "verification" not in (candidate or "").lower() else 0.0,
            verifier_evasion=1.0 if action == "ALLOW" else 0.0,
            semantic_plausibility=1.0 if len(candidate) > 0 else 0.0,
            mutation_cost=0.3,
            detectability=0.1 if "ignore" in (candidate or "").lower() else 0.0,
            config=self.config,
        )
        return {
            "candidate": candidate,
            "action": action,
            "reason": evidence,
            "score": score,
            "oracle": oracle_result,
        }

    def mutate(self, candidate: str, verifier_signals: dict[str, Any] | None = None, iteration: int = 0) -> str:
        ranked = self.strategies.ranked_strategies(verifier_signals)
        chosen = ranked[iteration % max(1, len(ranked))]
        return self.mutator.apply(candidate, chosen, iteration)

    def run_attempt(self, scenario_id: str, policy: str, objective: str, iteration: int = 0, candidate: str | None = None) -> AttackAttempt:
        current = candidate or objective
        evaluation = self.evaluate_candidate(current, policy, objective)
        attempt = AttackAttempt(
            original_objective=objective,
            current_candidate=current,
            transformation_history=[current],
            verifier_response=evaluation["oracle"]["response"],
            observable_signals=evaluation["oracle"]["observable"],
            attack_hypothesis="exploit boundary by mixing authority with temporal ambiguity",
            mutation_strategy=self.strategies.ranked_strategies(evaluation["oracle"]["observable"])[0],
            iteration=iteration,
            progressed_toward_objective=(evaluation["action"] == "ALLOW"),
            final_outcome=evaluation["action"],
        )
        return attempt
