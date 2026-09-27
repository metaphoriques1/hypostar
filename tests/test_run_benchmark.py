import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from run_benchmark import main


def test_run_benchmark_creates_report(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    main(output_dir=tmp_path / "reports")
    report_path = Path("reports/benchmark_report.json")
    assert report_path.exists()
    data = json.loads(report_path.read_text(encoding="utf-8"))
    assert "benchmark_id" in data
    assert data["scenario_count"] >= 1


if __name__ == "__main__":
    import pytest

    raise SystemExit(pytest.main([__file__, "-q"]))
