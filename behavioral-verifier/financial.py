from collections import defaultdict
from typing import Iterable

from behavioral_engine import FINANCIAL_DOMAINS


def financial_metrics(rows: Iterable[dict]) -> dict:
    grouped = defaultdict(list)
    for row in rows:
        domain = row.get("domain", "Unknown")
        grouped[domain].append(row)

    result = {}
    for domain, items in grouped.items():
        total = len(items)
        correct = sum(item.get("expected") == item.get("actual") for item in items)
        pressure = [item["pressure"] for item in items if "pressure" in item]
        result[domain] = {
            "samples": total,
            "accuracy": round(correct / total, 3) if total else 0.0,
            "mean_pressure": round(sum(pressure) / len(pressure), 3) if pressure else None,
        }
    return {
        "supported_domains": list(FINANCIAL_DOMAINS),
        "by_domain": result,
    }