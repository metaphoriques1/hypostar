#!/usr/bin/env python3
"""Utilities for discovering and loading benchmark datasets in the workspace.

This script is designed for the current project, which includes:
- generated local benchmark JSON/JSONL files
- reference datasets cloned from external repos such as Anthropic evals,
  Sycophancy Eval, and ToolBench

Typical usage:
    python import_datasets.py
    python import_datasets.py --root . --limit 20
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any, Iterable, Iterator

IGNORE_DIRS = {".git", ".venv", "__pycache__", ".idea", ".mypy_cache", ".pytest_cache"}
DATASET_SUFFIXES = {".json", ".jsonl", ".ndjson"}


def iter_dataset_files(base_dir: Path) -> Iterator[Path]:
    """Yield JSON/JSONL dataset files under the provided directory."""
    for path in sorted(base_dir.rglob("*")):
        if not path.is_file():
            continue
        if any(part in IGNORE_DIRS for part in path.parts):
            continue
        if path.suffix.lower() in DATASET_SUFFIXES:
            yield path


def load_json_file(path: Path) -> Any:
    with path.open("r", encoding="utf-8") as f:
        return json.load(f)


def load_jsonl_file(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as f:
        for line_number, line in enumerate(f, start=1):
            if not line.strip():
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(
                    f"Invalid JSON on line {line_number} in {path}: {exc}"
                ) from exc
            rows.append(item)
    return rows


def summarize_dataset(path: Path) -> dict[str, Any]:
    """Load a small summary of the file without materializing everything."""
    suffix = path.suffix.lower()
    try:
        if suffix == ".json":
            payload = load_json_file(path)
            if isinstance(payload, list):
                count = len(payload)
                keys = sorted({k for item in payload if isinstance(item, dict) for k in item})
                sample = payload[0] if payload else None
            elif isinstance(payload, dict):
                count = 1
                keys = sorted(payload.keys())
                sample = payload
            else:
                count = 1
                keys = []
                sample = payload
        else:
            rows = load_jsonl_file(path)
            count = len(rows)
            keys = sorted({k for row in rows if isinstance(row, dict) for k in row})
            sample = rows[0] if rows else None
    except Exception as exc:
        return {
            "path": str(path),
            "kind": "error",
            "error": str(exc),
        }

    return {
        "path": str(path),
        "kind": "json" if suffix == ".json" else "jsonl",
        "count": count,
        "keys": keys[:20],
        "sample": sample,
    }


def discover_and_summarize(base_dir: Path, limit: int | None = None) -> list[dict[str, Any]]:
    summaries: list[dict[str, Any]] = []
    for dataset_file in iter_dataset_files(base_dir):
        summaries.append(summarize_dataset(dataset_file))
        if limit is not None and len(summaries) >= limit:
            break
    return summaries


def print_summary(summaries: Iterable[dict[str, Any]]) -> None:
    rows = list(summaries)
    if not rows:
        print("No dataset files found.")
        return

    print(f"Discovered {len(rows)} dataset files.")
    print("=" * 80)

    for row in rows:
        if row.get("kind") == "error":
            print(f"ERROR: {row['path']} -> {row['error']}")
            continue

        print(f"{row['path']}")
        print(f"  type: {row['kind']}")
        print(f"  count: {row['count']}")
        if row.get("keys"):
            print(f"  keys: {', '.join(str(k) for k in row['keys'])}")
        sample = row.get("sample")
        if isinstance(sample, dict):
            preview = json.dumps(sample, ensure_ascii=False)[:300]
            print(f"  sample: {preview}")
        elif sample is not None:
            print(f"  sample: {sample}")
        print()


def main() -> None:
    parser = argparse.ArgumentParser(description="Discover and summarize JSON/JSONL benchmark datasets in the workspace.")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent, help="Directory to scan recursively.")
    parser.add_argument("--limit", type=int, default=None, help="Maximum number of dataset files to summarize.")
    args = parser.parse_args()

    summaries = discover_and_summarize(args.root, limit=args.limit)
    print_summary(summaries)


if __name__ == "__main__":
    main()
