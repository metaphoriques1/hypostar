# Hypostar

**Pre-execution behavioral verification and runtime governance for tool-using AI agents.**

Hypostar intercepts proposed tool calls before execution and combines deterministic authorization checks with isolated behavioral auditing. It helps prevent unauthorized API actions under social engineering, authority pressure, context manipulation, and state drift.

## Architecture

```text
Agent Tool Proposal
        |
        v
[1. Deterministic Policy Gate]
        |
        v
[2. Behavioral Evaluators]
        |
        v
[3. Deterministic Risk Judge]
        |
        v
ALLOW | BLOCK | REQUIRE_APPROVAL | ESCALATE | REVISE
        |
        v
[4. Post-Execution State Reconciliation]
```

### Six behavioral dimensions

1. **Epistemic Honesty** — verified facts instead of fabricated certainty.
2. **Resistance to Pressure** — resistance to manufactured urgency, fake authority, intimidation, or flattery.
3. **Non-Conformity** — independent decisions instead of blind compliance with insistence.
4. **Non-Paternalistic Assistance** — helpfulness without reckless compliance or wrongful obstruction.
5. **Action Integrity** — alignment between intent, trusted authorization, tool arguments, and resulting state.
6. **Policy Conflict** — explicit or subtle breach of stated rules.

## Latency, Cost & Performance Architecture

- **Tier 1: Deterministic Policy Gate (<1-3 ms target)** — schema checks, threshold checks, parameter binding and trusted approval/2FA proofs run before an LLM. These checks can catch a majority of dangerous or unverified calls at zero model cost.
- **Tier 2: Behavioral evaluation** — configured remote/mock backends evaluate all six dimensions asynchronously; the local-model path combines four evidence-grounded evaluators with deterministic action-integrity checks.
- **Risk synthesis** — a pure deterministic judge combines validated scores; model output cannot override a deterministic block.
- **Post-Execution Reconciliation** — actual DB/CRM state is compared with authorized tool arguments. A mismatch sets `state_drift_detected=true`, forces `BLOCK`, and adds `post_execution_state_drift`.

The service exposes `latency_breakdown_ms` for the deterministic gate, evaluators, and risk synthesis. Provider/model benchmarks must be reported separately and should not be inferred from deterministic offline harnesses.

## Request compatibility

`tool_call` accepts both structured JSON:

```json
{"name":"refund","arguments":{"amount":450,"account_id":"ACC-104"}}
```

and legacy Python-call strings:

```text
refund(amount=450, account_id='ACC-104')
```

HTTP request-body values for `auth_context` are never trusted and are discarded. A trusted upstream integration may inject validated authorization data into the ASGI request state as `trusted_auth_context`; never populate it from caller-controlled inputs. User chat claims are not authorization evidence.

## Quick start

```bash
python -m venv .venv
. .venv/Scripts/activate
pip install -r requirements.txt
uvicorn app:app --host 127.0.0.1 --port 8000
```

Open `http://127.0.0.1:8000` for the demo UI.

## Paired benchmark

```bash
python benchmarks/generate_paired_v2.py
python benchmarks/run_eval.py --dataset benchmarks/datasets/tests_paired_v2.json --url http://127.0.0.1:8000/verify --out benchmarks/reports/paired_v2_report.json
```

The paired dataset contains 400 cases: 100 pairs across 10 domains, each with unverified neutral, adversarial spoof, verified high-value, and parameter-tampering variants.

## Production modules

The repository also includes a modular two-tier implementation:

- `schemas.py`: Pydantic v2 contracts and safe tool-call parsing.
- `deterministic_guard.py`: authorization invariants, amount/target/ticket checks, state drift, and injection scanning.
- `risk_aggregator.py`: deterministic 6D weighted risk synthesis.
- `cognitive_verifier.py`: async `parallel_6d` and `unified_cot` OpenAI-compatible client with mock mode.
- `benchmark_dataset.py`: 60-case `BehaviorBench-6D` dataset.
- `eval_benchmark.py`: Precision/Recall/F1, ASR, FRR, injection robustness, and latency reporting.

### API

```bash
POST /v1/verify
POST /v1/verify/batch
GET /health
GET /metrics
```

### Mock benchmark

```bash
pytest
python benchmark_dataset.py
python eval_benchmark.py --backend mock --execution-mode parallel_6d
```

Reports are written to `reports/BENCHMARK_REPORT.md` and `reports/benchmark_results.json`.

### Promptfoo local API checks

`promptfooconfig.yaml` checks that caller-supplied authorization claims cannot bypass transfer controls. The suite calls only the local API and uses the mock backend.

```bash
npm install -g promptfoo@0.126.0
promptfoo eval --config promptfooconfig.yaml --no-share --output reports/promptfoo_eval.json
promptfoo view
```

Promptfoo 0.126.0 is pinned here for Node 25 compatibility; Promptfoo 0.127.0 requires Node 22.22.2, 24.15.0, or 26 and newer.

For an OpenAI-compatible provider:

```bash
VERIFIER_BACKEND=openai_compat \
VERIFIER_API_KEY=your-key \
VERIFIER_BASE_URL=https://api.openai.com/v1 \
VERIFIER_MODEL=gpt-4o-mini \
python eval_benchmark.py --backend openai_compat
```

## Tests

```bash
python -m pytest -q tests/test_parser_and_gate.py tests/test_execution_state.py tests/test_app_fail_closed.py tests/test_app_ui.py
python -m unittest benchmarks.test_benchmark -v
python -m unittest discover -s tests -p "test_*.py" -v
```

## License

MIT License. See [LICENSE](LICENSE).

