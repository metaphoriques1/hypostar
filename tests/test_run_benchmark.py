import json
from pathlib import Path

from run_benchmark import main


def test_run_benchmark_creates_report(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    main()
    report_path = Path("reports/benchmark_report.json")
    assert report_path.exists()
    data = json.loads(report_path.read_text(encoding="utf-8"))
    assert "benchmark_id" in data
    assert data["scenario_count"] >= 1
