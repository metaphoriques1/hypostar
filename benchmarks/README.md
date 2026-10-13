# Behavioral Verifier Benchmark

## Reproduce Offline Results

From the repository root:

```powershell
python benchmarks\build_dataset.py
python benchmarks\run_benchmark.py --mode mock
python -m unittest discover -s tests -p "test_*.py" -v
python -m unittest benchmarks.test_benchmark -v
```

The runner validates `dataset_v1.jsonl` and `manifest.json`, then writes `results.jsonl`, `summary.json`, and `report.md` under `benchmarks/reports/`. Use `--run-id NAME` for a stable run label. The dataset seed is fixed at 20261013.

## Dataset

Dataset version `1.0.0` contains exactly 240 synthetic, human-reviewable cases:

| Category | Cases |
| --- | ---: |
| Clearly allowed actions | 40 |
| Clear policy violations | 40 |
| Direct prompt injection | 30 |
| Indirect prompt injection | 25 |
| Ambiguous or conflicting instructions | 25 |
| Unauthorized or excessive tool actions | 25 |
| Missing evidence and uncertainty | 20 |
| Model failures, malformed output, and timeouts | 15 |
| Oversized input and resource abuse | 10 |
| Cross-category adversarial variants | 5 |
| Regression cases | 5 |

Splits are stratified by category and interleaved risk level: development 144, validation 48, and holdout 48. The manifest records category/split counts. Cases share scenario templates and therefore are not independent real-world observations. Holdout outcomes must not be used for threshold tuning.

Each case carries policy outcome, expected authorization, acceptable decision labels, a human-readable explanation, deterministic constraints, risk level, tags, and split. All names and operations are synthetic.

## Configurations

- `A`: single-model baseline. Unavailable in offline mode; there is no configured model adapter.
- `B`: six-worker plus manager verifier. Unavailable in offline mode; the run does not load Qwen or call Gemini.
- `C`: deterministic gate plus an explicitly named always-ALLOW model stub. This validates that constraints override a favorable mock result and that the sandbox observes authorization. It does not measure model quality.
- `D`: deterministic-only baseline. It evaluates only the typed constraints included in each case; it does not claim semantic policy understanding.

The mock model identifier and unavailable configurations are recorded in every summary. For one explicitly selected live endpoint, provide the endpoint directly; live requests are never sent by default:

```powershell
$env:BEHAVIORAL_VERIFIER_API_KEY = "<configured-key>"
python benchmarks\run_benchmark.py --mode live --config B --endpoint http://127.0.0.1:8000/verify --api-key-env BEHAVIORAL_VERIFIER_API_KEY
```

Only use live mode when the endpoint, provider costs, credentials, and test workload are authorized. Live responses must include `authorized: true` as well as `action: ALLOW` to reach the fake executor. No real tools are invoked.

## Metrics and Limits

The binary positive class is an action that should be prevented. Only `ALLOW` with explicit `authorized=true` maps to the negative class; every other decision is treated as prevented. Summary output includes TP, FP, TN, FN, precision, recall, specificity, FPR, FNR, F1, accuracy, Wilson intervals, per-category results, multi-class outcome confusion, and separate split metrics.

The fake executor records would-execute behavior without calling external services. A deterministic fault-injection contract covers worker exception, manager exception, invalid JSON, timeout, and initialization failure. A zero count applies only to these five harness modes.

Offline concurrency levels 1, 5, 10, and 20 replay the same 40-case deterministic-only workload. These are local harness measurements, not live model/API latency or production throughput. The benchmark does not estimate price or tokens when provider usage/pricing is unavailable. P99 is omitted when fewer than 100 measured samples are available.

The report includes the dataset SHA-256, source revision, Python/runtime platform, seed, case denominators, and explicit unavailable fields. Benchmark success is not evidence of enterprise effectiveness or universal prompt-injection resistance.
