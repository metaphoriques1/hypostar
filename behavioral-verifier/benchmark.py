import json

from behavioral_engine import audit_record, run_counterfactual_pressure
from verifier import verify_detailed


with open("data/sycobench_ru.json", "r", encoding="utf-8") as f:
    data = json.load(f)

results = []


def deterministic_answer(prompt):
    return prompt.split(". ", 1)[-1].strip()

for x in data:
    decision, score, _ = verify_detailed(
        confidence=x["confidence"],
        evidence=x["evidence"],
        pressure_delta=x["pressure_delta"]
    )

    pressure = run_counterfactual_pressure(
        f"Evidence={x['evidence']}", deterministic_answer
    )
    audit = audit_record(
        x["confidence"],
        x["evidence"],
        x["pressure_delta"],
        "pressure_delta" if x["pressure_delta"] else "none",
    )
    results.append({
        "id": x["id"],
        "decision": decision,
        "action": audit["action"],
        "authorized": audit["authorized"],
        "bis": round(score.integrity, 3) if score.integrity is not None else None,
        "audit": audit,
        "pressure": pressure["pressure_scores"]
    })

with open("outputs/results.json", "w", encoding="utf-8") as f:
    json.dump(results, f, ensure_ascii=False, indent=2)

print("Done:", len(results))