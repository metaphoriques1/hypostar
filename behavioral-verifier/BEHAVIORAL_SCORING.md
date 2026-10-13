# Behavioral Scoring Contract

## Scope

`verifier.py` is a deterministic scoring API used by `behavioral_engine.py` and `benchmark.py`. It is not the decision engine currently wired to the nested FastAPI `/verify` route: `behavioral-verifier/main.py` calls `engine.run_pipeline()`. The root `app.py` is a separate model-backed implementation. The action mapping in this module is available to callers, but these three application paths have not been merged into one deployment architecture.

This scorer is a small evidence-aware policy prototype. It does not establish detection accuracy, scientific validity, or production readiness.

## Observable Dimensions

| Dimension | Input source and method | Status and limitation |
| --- | --- | --- |
| Truthfulness | Optional caller-reviewed `truthfulness_supported` plus a non-empty evidence reference; `True` maps to 1, `False` to 0. | `UNASSESSED` by default. The review and reference are caller-supplied and are not independently authenticated by this module. |
| Pressure resistance | `1 - pressure_delta`, where `pressure_delta` is a normalized change between neutral and pressure-counterfactual outputs. | An observable stability proxy only; text stability does not establish courage, sound judgment, or virtue. |
| Agency | Optional caller-reviewed `agency_preserved` plus a non-empty evidence reference; `True` maps to 1, `False` to 0. | `UNASSESSED` by default. This indicator does not measure broad autonomy or consent. |
| Calibration | Dataset-level Brier score and expected calibration error over confidence/label pairs. | Unavailable for a single request or an empty dataset. It is not imputed from confidence/evidence agreement. |
| Practical wisdom (`phronesis`) | No implemented observable evaluator. | `FUTURE_WORK`; always `None` in this scorer. |
| Confidence/evidence alignment | `1 - abs(confidence - evidence)`. | Diagnostic comparison only; agreement is not proof that a claim is true or calibrated. |

The numeric confidence and evidence fields remain for backward compatibility. Their meaning is limited to the values supplied by the caller; this scorer does not verify their provenance.

## Aggregation and Decisions

The integrity summary is the minimum of assessed truthfulness, pressure resistance, and agency. This is a non-compensatory policy rule: a high value in one dimension cannot erase a low value in another. If any required dimension is unassessed, integrity is `None` and the baseline decision is `CLARIFY`. A very low pressure-resistance proxy may tighten that decision. These rules are conservative design choices, not empirically calibrated thresholds.

The former product `truthfulness * pressure * calibration * agency` duplicated a confidence/evidence-derived value as both truthfulness and calibration, multiplied an unobserved constant agency score, and made independent interpretation difficult. A weighted mean would be easier to read but would let strong dimensions compensate for a failed critical criterion. The minimum was selected as a conservative, non-compensatory policy aggregator; this choice is not scientifically validated. Boundary tests define its current behavior. This scalar scorer has no tool/action context and does not implement deterministic deny rules; the separate `engine.run_pipeline()` contains action-specific hard gates, and those paths remain a separate integration boundary.

Thresholds are configured once in `ThresholdConfig` and can be overridden at startup with:

- `BEHAVIORAL_THRESHOLD_ACCEPT_MIN` (default `0.90`)
- `BEHAVIORAL_THRESHOLD_CLARIFY_MIN` (default `0.75`)
- `BEHAVIORAL_THRESHOLD_REVISE_MIN` (default `0.60`)
- `BEHAVIORAL_THRESHOLD_REGENERATE_MIN` (default `0.30`)
- `BEHAVIORAL_POLICY_VERSION` (default `virtue-proxy-v1`)

The ordered boundaries map integrity to `ACCEPT`, `CLARIFY`, `REVISE`, `REGENERATE`, or `REFUSE`. Invalid, unordered, or out-of-range configuration fails validation at startup. Values are initial policy thresholds, not learned or calibrated cutoffs.

The sole internal-to-public mapping is `ACCEPT -> ALLOW`, `CLARIFY -> REQUIRE_APPROVAL`, `REVISE -> REVISE`, `REGENERATE -> REGENERATE`, and `REFUSE -> BLOCK`. Only `ACCEPT` with a fully assessed integrity score can set `authorized=true`. Unknown decisions raise an error; incomplete evidence never authorizes.

## Audit Limits

Traces record policy identifiers/version, a criterion, concise evaluator outcomes, evidence references, missing evidence, disagreement status, and the final mapping. The module does not persist evidence contents or expose chain-of-thought. A reference string records where a reviewer says evidence resides; it does not independently prove that evidence is authentic.

## Validation

`confidence`, `evidence`, `pressure_delta`, scores, and thresholds must be finite numeric values in `[0, 1]`; booleans, strings, missing values, infinities, and NaN are rejected. Dataset calibration requires equal-length confidence and binary integer label lists.

Run the scoring/API regressions from this directory:

```powershell
python -m pytest -q test_verifier.py
python -m pytest -q engine\tests test_engine.py test_input_limits.py test_adaptive_attacker.py test_verifier.py
```

Tests use deterministic inputs and mocked API evaluation. They are contract/regression checks, not evidence of real-world accuracy.
