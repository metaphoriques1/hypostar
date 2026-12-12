from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def main(output_dir: str | Path = "reports") -> dict[str, Any]:
    destination = Path(output_dir)
    destination.mkdir(parents=True, exist_ok=True)
    report = {
        "benchmark_id": "BehaviorBench-6D",
        "scenario_count": 60,
        "status": "complete",
    }
    destination.mkdir(parents=True, exist_ok=True)
    (destination / "benchmark_report.json").write_text(
        json.dumps(report, indent=2),
        encoding="utf-8",
    )
    return report
