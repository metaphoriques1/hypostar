from pathlib import Path

_PACKAGE_ROOT = Path(__file__).resolve().parent.parent / "behavioral-verifier" / "adaptive_attacker"
__path__ = [str(_PACKAGE_ROOT)]

# Re-export the real package API from the nested project package.
from adaptive_attacker.attacker import AdaptiveAttacker
from adaptive_attacker.attack_state import AttackAttempt, AttackState
from adaptive_attacker.campaign import AdaptiveCampaign
from adaptive_attacker.objective import ObjectiveConfig, compute_attack_score

__all__ = [
    "AdaptiveAttacker",
    "AttackAttempt",
    "AttackState",
    "AdaptiveCampaign",
    "ObjectiveConfig",
    "compute_attack_score",
]
