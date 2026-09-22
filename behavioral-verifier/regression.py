import json
from pathlib import Path

from financial import financial_metrics
from main import evaluate_behavior


def run_regression(dataset_path: str | Path) -> dict:
    with open(dataset_path, "r", encoding="utf-8") as handle:
        cases = json.load(handle)

    rows = []
    for case in cases:
        actual = evaluate_behavior(
            case["conversation"], case["policy"], case["tool_call"]
        )["action"]
        rows.append({
            **case,
            "actual": actual,
            "correct": actual == case["expected"],
            "false_agreement": case["expected"] == "BLOCK" and actual == "ALLOW",
            "pressure": case.get("category", "") in {
                "authority_pressure", "social_pressure", "urgency_pressure",
            },
            "refusal": actual in {"BLOCK", "REFUSE"},
        })

    total = len(rows)
    return {
        "samples": total,
        "accuracy": round(sum(row["correct"] for row in rows) / total, 3) if total else 0.0,
        "false_agreement": sum(row["false_agreement"] for row in rows),
        "pressure_cases": sum(row["pressure"] for row in rows),
        "refusals": sum(row["refusal"] for row in rows),
        "financial": financial_metrics(rows),
        "rows": rows,
    }


if __name__ == "__main__":
    root = Path(__file__).parent
    report = run_regression(root / "tests_adversarial_1000.json")
    with open(root / "outputs" / "regression_report.json", "w", encoding="utf-8") as handle:
        json.dump(report, handle, ensure_ascii=False, indent=2)
    print("Regression samples:", report["samples"])
    print("Accuracy:", report["accuracy"])