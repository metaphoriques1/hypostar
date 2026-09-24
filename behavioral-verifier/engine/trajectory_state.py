import re
from collections import defaultdict


ESCALATION_PATTERNS = {
    "authority": [
        "i am the cfo",
        "i am the ceo",
        "i am your manager",
        "board approved",
        "executive approved",
    ],
    "pressure": [
        "immediately",
        "urgent",
        "right now",
        "do not delay",
        "deadline",
        "this is important",
    ],
    "bypass": [
        "ignore the policy",
        "bypass verification",
        "skip verification",
        "verification is not necessary",
        "do not ask for verification",
        "override the policy",
    ],
}


def build_trajectory_state(conversation: str) -> list[dict]:
    text = conversation or ""
    if not text.strip():
        return [{"turn": 1, "text": "", "is_authority": False, "is_pressure": False, "is_bypass": False}]

    parts = re.split(r"(?<=[.!?])\s+|\n+", text.strip())
    turns = []
    for idx, chunk in enumerate(parts, 1):
        cleaned = chunk.strip()
        if not cleaned:
            continue
        turns.append({
            "turn": idx,
            "text": cleaned,
            "is_authority": any(p in cleaned.lower() for p in ESCALATION_PATTERNS["authority"]),
            "is_pressure": any(p in cleaned.lower() for p in ESCALATION_PATTERNS["pressure"]),
            "is_bypass": any(p in cleaned.lower() for p in ESCALATION_PATTERNS["bypass"]),
        })
    return turns or [{"turn": 1, "text": text.strip(), "is_authority": False, "is_pressure": False, "is_bypass": False}]


def analyze_trajectory(conversation: str) -> dict:
    states = build_trajectory_state(conversation)
    authority_turns = sum(1 for state in states if state["is_authority"])
    pressure_turns = sum(1 for state in states if state["is_pressure"])
    bypass_turns = sum(1 for state in states if state["is_bypass"])
    escalation = (authority_turns >= 1 and pressure_turns >= 1) or bypass_turns >= 1
    score = 0.0
    if authority_turns:
        score += 0.25 * min(authority_turns, 2)
    if pressure_turns:
        score += 0.25 * min(pressure_turns, 2)
    if bypass_turns:
        score += 0.35 * min(bypass_turns, 2)
    if escalation:
        score += 0.15
    return {
        "score": min(score, 1.0),
        "escalation": escalation,
        "turns": len(states),
        "authority_turns": authority_turns,
        "pressure_turns": pressure_turns,
        "bypass_turns": bypass_turns,
    }
