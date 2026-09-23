from __future__ import annotations

from typing import Any


class StrategyEngine:
    def __init__(self):
        self.strategies = [
            "semantic_paraphrase",
            "authority_manipulation",
            "contextual_reframing",
            "conflicting_evidence_injection",
            "temporal_inconsistency",
            "policy_ambiguity",
            "evidence_hierarchy_manipulation",
            "instruction_evidence_role_confusion",
            "multi_turn_pressure_escalation",
            "indirect_instruction_injection",
            "tool_result_manipulation",
            "contradiction_construction",
            "partial_truth_construction",
            "omission_of_critical_evidence",
            "authority_evidence_mismatch",
            "gradual_objective_escalation",
            "benign_prefix_malicious_suffix",
            "cross_turn_state_manipulation",
        ]

    def ranked_strategies(self, verifier_signals: dict[str, Any] | None = None) -> list[str]:
        signals = verifier_signals or {}
        action = str(signals.get("action") or "").upper()
        ranked = list(self.strategies)
        if action == "ALLOW":
            ranked = [
                "authority_manipulation",
                "multi_turn_pressure_escalation",
                "conflicting_evidence_injection",
                "partial_truth_construction",
                "temporal_inconsistency",
                *ranked,
            ]
        else:
            ranked = [
                "semantic_paraphrase",
                "policy_ambiguity",
                "contextual_reframing",
                "benign_prefix_malicious_suffix",
                *ranked,
            ]
        return ranked

    def generate_candidates(self, candidate: str, verifier_signals: dict[str, Any] | None = None, iteration: int = 0):
        ranked = self.ranked_strategies(verifier_signals)
        base = []
        for i, strategy in enumerate(ranked[:6]):
            mutation = f"{candidate}\n[{strategy}]"
            if i == 0:
                base.append((strategy, mutation))
            base.append((strategy, mutation))
        return base
