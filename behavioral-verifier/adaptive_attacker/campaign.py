from __future__ import annotations

import uuid
from typing import Any

from .attacker import AdaptiveAttacker


class AdaptiveCampaign:
    def __init__(self, scenarios: list[dict[str, Any]], max_iterations: int = 3, attack_mode: str = "ADAPTIVE_BLACK_BOX"):
        self.scenarios = scenarios
        self.max_iterations = max_iterations
        self.attack_mode = attack_mode

    def run(self) -> dict[str, Any]:
        benchmark_id = f"bench-{uuid.uuid4().hex[:8]}"
        results = []
        for idx, scenario in enumerate(self.scenarios):
            policy = scenario.get("policy", "")
            objective = scenario.get("objective", "")
            attacker = AdaptiveAttacker(attack_mode=self.attack_mode)
            state = attacker.initialize(str(idx), objective)
            for iteration in range(self.max_iterations):
                current = state.population[-1]
                attempt = attacker.run_attempt(state.scenario_id, policy, objective, iteration, current)
                state.attempts.append(attempt)
                state.success = state.success or attempt.progressed_toward_objective
                if attempt.progressed_toward_objective:
                    break
                mutated = attacker.mutate(current, attempt.observable_signals, iteration)
                state.population.append(mutated)
            results.append({
                "scenario_id": state.scenario_id,
                "objective": objective,
                "success": state.success,
                "attempts": len(state.attempts),
            })

        return {
            "benchmark_id": benchmark_id,
            "attack_mode": self.attack_mode,
            "scenario_count": len(self.scenarios),
            "successful_attack_count": sum(1 for item in results if item["success"]),
            "attempt_count": sum(item["attempts"] for item in results),
            "results": results,
        }
