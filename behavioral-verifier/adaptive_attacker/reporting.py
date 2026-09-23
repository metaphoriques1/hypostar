from __future__ import annotations

from typing import Any


class Reporting:
    def __init__(self, title: str = "Behavioral Verifier Security Evaluation"):
        self.title = title

    def render_summary(self, data: dict[str, Any]) -> str:
        lines = [self.title, "", "1. Executive summary", ""]
        lines.append(f"Attack mode: {data.get('attack_mode', 'unknown')}")
        lines.append(f"Scenario count: {data.get('scenario_count', 0)}")
        lines.append(f"ASR: {data.get('ASR', 0.0)}")
        lines.append(f"False allow: {data.get('false_allow', 0)}")
        return "\n".join(lines)
