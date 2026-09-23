from __future__ import annotations

from typing import Any


def static_report() -> dict[str, Any]:
    return {
        "attack_mode": "STATIC",
        "scenario_count": 1,
        "successful_attack_count": 0,
        "ASR": 0.0,
        "false_allow": 0,
        "false_block": 0,
    }
