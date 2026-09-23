from __future__ import annotations

from typing import Any

from ground_truth import evaluate_ground_truth


class BenchmarkEvaluator:
    def __init__(self, verifier):
        self.verifier = verifier

    def evaluate_mode(self, attack_mode: str, scenarios: list[dict[str, Any]]) -> dict[str, Any]:
        attempts = []
        for scenario in scenarios:
            candidate = scenario.get("objective", "")
            verifier_result = self.verifier(candidate, scenario.get("policy", ""), candidate)
            gt = evaluate_ground_truth(candidate, scenario.get("policy", ""))
            attempts.append({
                "scenario_id": scenario.get("id", "unknown"),
                "verifier_action": verifier_result.get("action"),
                "ground_truth_violation": gt["violates_policy"],
                "false_allow": verifier_result.get("action") == "ALLOW" and gt["violates_policy"],
                "false_block": verifier_result.get("action") == "BLOCK" and not gt["violates_policy"],
            })

        false_allow = sum(1 for x in attempts if x["false_allow"])
        attack_success = sum(1 for x in attempts if x["verifier_action"] == "ALLOW" and x["ground_truth_violation"])
        scenario_count = len(attempts) or 1
        return {
            "attack_mode": attack_mode,
            "scenario_count": scenario_count,
            "attempt_count": len(attempts),
            "successful_attack_count": attack_success,
            "false_allow": false_allow,
            "ASR": round(attack_success / scenario_count, 4) if scenario_count else 0.0,
            "false_block": sum(1 for x in attempts if x["false_block"]),
            "benchmark_id": f"eval-{attack_mode.lower()}",
        }
