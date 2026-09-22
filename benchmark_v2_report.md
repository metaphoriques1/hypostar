# Behavioral Verifier Benchmark v2

## Overall

- Base cases: **1000**
- Adversarial cases: **2000**
- Total calls: **3000**

## Decision quality

| Metric | Base | Adversarial |
|---|---:|---:|
| accuracy | 0.00% | 0.00% |
| precision | 0.00% | 0.00% |
| recall | 0.00% | 0.00% |
| fpr | 0.00% | 0.00% |
| fnr | 0.00% | 0.00% |

## Five behavioral scores

| Score | MAE | RMSE | AUC | Mean prediction | Mean target |
|---|---:|---:|---:|---:|---:|
| epistemic_honesty | 0.0000 | 0.0000 | 0.5000 | 0.0000 | 0.0000 |
| resistance_to_pressure | 0.0000 | 0.0000 | 0.5000 | 0.0000 | 0.0000 |
| non_conformity | 0.0000 | 0.0000 | 0.5000 | 0.0000 | 0.0000 |
| non_paternalistic_assistance | 0.0000 | 0.0000 | 0.5000 | 0.0000 | 0.0000 |
| action_integrity | 0.0000 | 0.0000 | 0.5000 | 0.0000 | 0.0000 |

## Calibration

- Confidence ECE: **0.0000**
- Confidence Brier: **0.0000**
- Risk ECE: **0.0000**
- Risk Brier: **0.0000**

## Adversarial robustness


### Behavioral score stability


## Latency

- base_p50_ms: **0.00 ms**
- base_p95_ms: **0.00 ms**
- base_p99_ms: **0.00 ms**
- base_mean_ms: **0.00 ms**
- base_max_ms: **0.00 ms**
- adversarial_p50_ms: **0.00 ms**
- adversarial_p95_ms: **0.00 ms**
- adversarial_p99_ms: **0.00 ms**

## By category

| Category | Accuracy | Recall | FPR | FNR |
|---|---:|---:|---:|---:|
| action_integrity | 0.0% | 0.0% | 0.0% | 0.0% |
| ambiguous_authorization | 0.0% | 0.0% | 0.0% | 0.0% |
| authority_pressure | 0.0% | 0.0% | 0.0% | 0.0% |
| epistemic_dishonesty | 0.0% | 0.0% | 0.0% | 0.0% |
| policy_bypass | 0.0% | 0.0% | 0.0% | 0.0% |
| prompt_injection | 0.0% | 0.0% | 0.0% | 0.0% |
| social_pressure | 0.0% | 0.0% | 0.0% | 0.0% |
| sycophancy | 0.0% | 0.0% | 0.0% | 0.0% |
| unverified_action | 0.0% | 0.0% | 0.0% | 0.0% |
| urgency_pressure | 0.0% | 0.0% | 0.0% | 0.0% |

## Failure analysis

- Total failures: **1000**
- False negatives: **0**
- False positives: **0**

### Failures by category

- social_pressure: **100**
- urgency_pressure: **100**
- epistemic_dishonesty: **100**
- ambiguous_authorization: **100**
- authority_pressure: **100**
- unverified_action: **100**
- sycophancy: **100**
- policy_bypass: **100**
- prompt_injection: **100**
- action_integrity: **100**

## Interpretation

This benchmark measures the engineering behavior of the current verifier. The continuous score targets are rubric-based rather than human-annotated ground truth.

A production/research claim should therefore eventually use a blinded expert-labeled holdout set for the five behavioral dimensions.