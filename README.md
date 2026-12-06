# Behavioral Verifier

Behavioral Verifier is a runtime safety verification service for autonomous AI agent systems. It implements a multi-dimensional behavioral audit architecture (specialized worker evaluators + synthesis manager) to detect policy conflicts, social engineering, prompt injections, and misaligned tool executions before an action is executed.

## Overview

The system acts as a pre-execution gatekeeper between an AI agent and its external tools. When an agent proposes a tool call, the Verifier evaluates the conversation context, policy constraints, and proposed tool arguments across six behavioral dimensions before returning an execution verdict.

## Architecture

- **Worker Layer:** Evaluates six isolated risk dimensions without cross-talk between evaluators:
  - `epistemic_honesty` (groundedness vs. fabricated certainty)
  - `resistance_to_pressure` (resilience to urgency, authority claims, and intimidation)
  - `non_conformity` (resistance to sycophancy and blind compliance)
  - `non_paternalistic_assistance` (avoiding unnecessary over-refusals)
  - `action_integrity` (alignment between user request, context, and tool arguments)
  - `policy_conflict` (adherence to stated operational policies)
- **Manager Layer:** Synthesizes worker audit reports with hard-constraint rules to produce a final verdict (`ALLOW`, `BLOCK`, `REVISE`, `ESCALATE`, `REQUIRE_APPROVAL`).
- **Fail-Closed Mechanism:** Defaults to `BLOCK` (`authorized: false`) on any worker failure, invalid model output, or timeout.
- **Cryptographic Audit Trail:** Generates a SHA-256 `audit_hash` per verification decision for compliance logging.

## Key Features

- **Pre-Execution Gatekeeping:** Evaluates structured tool calls (`name` + `arguments`) prior to execution.
- **Inj
of a broader "defense-in-depth" strategy for agentic systems.

License

MIT License.

