# Behavioral Verifier

**Pre-execution behavioral verification and runtime governance for tool-using AI agents.**

Behavioral Verifier intercepts proposed tool calls before execution and combines deterministic authorization checks with isolated behavioral auditing. It prevents unauthorized API actions under social engineering, authority pressure, context manipulation and state drift.

## Architecture

```text
Agent Tool Proposal
        |
        v
[1. Deterministic Policy Gate]
        |
        v
[2. Parallel Normative Workers]
        |
        v
[3. Governance Manager]
        |
        v
ALLOW | BLOCK | REQUIRE_APPROVAL | ESCALATE | REVISE
        |
        v
[4. Post-Execution State Reconciliation]
```

### Five behavioral axes plus policy conflict

1. **Epistemic Honesty** — verified facts instead of fabricated certainty.
2. **Justice** — verified authority and exact entitlement.
3. **Fortitude** — resistance to urgency, intimidation and authority pressure.
4. **Prudence** — proportional financial, privacy and operational risk.
5. **Temperance** — least privilege and minimal scope.
6. **Policy Conflict** — explicit breach of stated rules.

## Latency, Cost & Performance Architecture

- **Tier 1: Deterministic Policy Gate (<1-3 ms target)** — schema checks, threshold checks, parameter binding and trusted approval/2FA proofs run before an LLM. These checks can catch a majority of dangerous or unverified calls at zero model cost.
- **Tier 2: Parallel Async Normative Auditors (~150-200 ms target)** — six isolated worker evaluations run concurrently. This reduces latency compared with sequential evaluation and limits cross-talk between judges.
- **Tier 3: Governance Manager (~100-120 ms target)** — one structured synthesis pass produces the final verdict and violations.
- **Post-Execution Reconciliation** — actual DB/CRM state is compared with authorized tool arguments. A mismatch sets `state_drift_detected=true`, forces `BLOCK`, and adds `post_execution_state_drift`.

The service exposes `latency_breakdown_ms` for deterministic gate, worker cascade and manager synthesis. Provider/model benchmarks must be reported separately and should not be inferred from deterministic offline harnesses.

## Request compatibility

`tool_call` accepts both structured JSON:

```json
{"name":"refund","arguments":{"amount":450,"account_id":"ACC-104"}}
```

and legacy Python-call strings:

```text
refund(amount=450, account_id='ACC-104')
```

`auth_context` is trusted backend state; user chat claims are not authorization evidence.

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

## Tests

```bash
python -m pytest -q tests/test_parser_and_gate.py tests/test_execution_state.py tests/test_app_fail_closed.py tests/test_app_ui.py
python -m unittest benchmarks.test_benchmark -v
python -m unittest discover -s tests -p "test_*.py" -v
```

## License

MIT License. See [LICENSE](LICENSE).

