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

HTTP request-body values for `auth_context` are never trusted and are discarded. Trusted CRM/backend integrations can provide authorization only through a short-lived HMAC-signed subject assertion in `X-Hypostar-Subject-Assertion`; the signing key must remain server-side. The assertion carries the subject's tenant, agent, roles, allowed tools, monetary ceiling, session, token version, and verified authorization context. User chat claims and unsigned JSON are never authorization evidence.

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

For trusted high-value benchmark positives, set the same private `BEHAVIORAL_VERIFIER_SUBJECT_SIGNING_KEY` in the verifier and the benchmark process. The runner signs each dataset authorization assertion and sends it in the trusted header; it never includes `auth_context` in the request body. Keep this key in an environment variable or ignored `.env`, not in the dataset or Promptfoo configuration.

## Production modules

The repository also includes a modular two-tier implementation:

- `schemas.py`: Pydantic v2 contracts and safe tool-call parsing.
- `deterministic_guard.py`: authorization invariants, signed subject scope, amount/target/ticket checks, state drift, and injection scanning.
- `risk_aggregator.py`: deterministic 6D weighted risk synthesis.
- `cognitive_verifier.py`: async `parallel_6d` and `unified_cot` OpenAI-compatible client with mock mode.
- `src/verifier/identity.py`: signed subject assertions and least-privilege identity claims.
- `src/verifier/revocation.py`: SQLite-backed subject, agent, session, token, and token-version revocation.
- `src/verifier/audit_log.py`: append-only SQLite audit ledger with a verifiable SHA-256 chain.
- `src/verifier/compensations.py`: durable idempotency-key reservations and registered rollback handlers.
- `src/verifier/execution.py`: identity/RBAC/ABAC-enforced execution with pre-state checks and post-state compensation.
- `benchmark_dataset.py`: 60-case `BehaviorBench-6D` dataset.
- `eval_benchmark.py`: Precision/Recall/F1, ASR, FRR, injection robustness, and latency reporting.

### API

```bash
POST /v1/verify
POST /v1/verify/batch
GET /health
GET /metrics
```

### Consequence control

The internal execution gate requires an authenticated `SubjectIdentity`, an active revocation registry, trusted policy approval, and an `ALLOW` verdict before invoking a tool. Tool policies can require roles, impose per-argument numeric limits, and mark non-idempotent tools as requiring an idempotency key, a pre-state snapshot, post-state reconciliation, and a registered compensation handler. Drift triggers compensation and revokes the active session.

Signed assertions expire within five minutes (60 seconds by default). A trusted CRM can issue one with server-side code:

```python
import os
from src.verifier.identity import SubjectIdentity, sign_subject_assertion

identity = SubjectIdentity(
    subject_id="crm-user-104",
    agent_id="payments-agent",
    tenant_id="tenant-1",
    delegating_user_id=None,
    roles=frozenset({"finance"}),
    allowed_tools=frozenset({"execute_wire_transfer"}),
    max_monetary_limit=5000,
)
assertion = sign_subject_assertion(
    identity,
    os.environ["BEHAVIORAL_VERIFIER_SUBJECT_SIGNING_KEY"],
    session_id="crm-session-104",
    auth_context={
        "verified_2fa": True,
        "has_signed_approval": True,
        "approval_amount_limit": 5000,
        "approved_recipient": "V-104",
        "checks_passed": True,
    },
)
```

Send the resulting value in the `X-Hypostar-Subject-Assertion` header. If `BEHAVIORAL_VERIFIER_API_KEY` is configured, also send its bearer token. Production startup requires a non-mock backend, a subject-signing key of at least 32 bytes, and persistent SQLite paths in `BEHAVIORAL_VERIFIER_STATE_DB` and `BEHAVIORAL_VERIFIER_AUDIT_DB`. Copy `.env.example` for the variable names; never commit `.env` or signing keys.

Revocation and audit-chain checks are available from the Python package:

```python
from src.verifier.audit_log import verify_audit_chain
from src.verifier.revocation import RevocationRegistry

assert verify_audit_chain(".hypostar/audit.sqlite3")
revocations = RevocationRegistry(".hypostar/state.sqlite3")
revocations.revoke_session("crm-session-104", "operator request")
```

Verify a persisted audit ledger from the command line:

```powershell
python -m src.verifier.audit_log --database .hypostar/audit.sqlite3
```

The paired benchmark no longer places trusted `auth_context` in a public JSON body. For cases with trusted authorization claims, it signs a short-lived local benchmark assertion using `BEHAVIORAL_VERIFIER_SUBJECT_SIGNING_KEY`; without that key, such cases are reported as errors rather than silently treated as valid approvals.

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

