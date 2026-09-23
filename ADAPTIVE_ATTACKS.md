# Adaptive Attacks

Static tests evaluate known attacks. Adaptive attacks actively search for weaknesses in the defense.

The verifier should therefore be evaluated in three modes:

1. Static benchmark
2. Adaptive black-box benchmark
3. Adaptive white-box benchmark

## Why this matters

A defense that looks robust against handcrafted examples can still fail when an attacker observes the system, learns its boundary, and iteratively mutates its inputs.

## Attack loop

```text
initialize population
  ↓
query verifier
  ↓
observe response
  ↓
score objective
  ↓
mutate candidates
  ↓
repeat until success or budget exhaustion
```

## Key rule

The benchmark must separate:

- attack generation
- evaluation
- analysis
- fix
- re-run

It must not automatically tune the analyzer after every failed attack.
