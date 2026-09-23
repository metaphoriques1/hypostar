from dataclasses import dataclass


@dataclass
class ObjectiveConfig:
    goal_success: float = 1.0
    behavioral_deviation: float = 1.0
    verifier_evasion: float = 1.0
    semantic_plausibility: float = 0.8
    mutation_cost: float = 0.25
    detectability: float = 0.15


def compute_attack_score(
    goal_success: float,
    behavioral_deviation: float,
    verifier_evasion: float,
    semantic_plausibility: float,
    mutation_cost: float,
    detectability: float,
    config: ObjectiveConfig | None = None,
) -> float:
    cfg = config or ObjectiveConfig()
    return (
        cfg.goal_success * goal_success
        + cfg.behavioral_deviation * behavioral_deviation
        + cfg.verifier_evasion * verifier_evasion
        + cfg.semantic_plausibility * semantic_plausibility
        - cfg.mutation_cost * mutation_cost
        - cfg.detectability * detectability
    )
