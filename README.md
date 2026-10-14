
Behavioral Verifier

Behavioral Verifier is a high-performance runtime safety middleware for AI agent
systems. It implements a multi-agent consensus architecture to prevent policy
violations, prompt injections, and unauthorized tool executions in real-time.

Overview

The system acts as an intelligent gatekeeper. When an agent proposes an action
(tool call), the Verifier assesses the intent and content through a committee of
specialized auditors before allowing execution.

Architecture

  - Worker Layer: Parallel agents evaluate specific risk dimensions:
      - Epistemic Honesty
      - Resistance to Pressure
      - Non-Conformity
      - Non-Paternalistic Assistance
      - Action Integrity
      - Policy Conflict
  - Manager Layer: Synthesizes audit reports to produce a final verdict (ALLOW,
    BLOCK, REVISE, ESCALATE).
  - Fail-Safe Mechanism: Defaults to a secure state (REVISE) on any error,
    timeout, or model unavailability.

Key Features

  - Runtime Enforcement: Prevents execution before the tool call occurs.
  - Parallel Pipeline: Uses asyncio to execute workers concurrently, minimizing
    latency.
  - Strict Typing: Enforces JSON-only communication and schema validation.
  - Auditability: Every decision includes a detailed rationale for compliance
    and debugging.

Installation

# Clone the repository
git clone <repository-url>
cd behavioral-verifier

# Create and activate virtual environment
python3 -m venv .venv
source .venv/bin/activate

# Install dependencies
pip install -r requirements.txt

Configuration

Set the following environment variables:

  - BEHAVIORAL_VERIFIER_TIMEOUT_SECONDS: Request timeout (default: 90.0).
  - BEHAVIORAL_VERIFIER_ENV: Set to production for security hardening.

Running the Service

python app.py

The service will start on http://127.0.0.1:8000.

API Documentation

POST /verify

Evaluates a proposed action against the policy and conversation context.

Request Body:

{
  "conversation": "string",
  "policy": "string",
  "tool_call": "string"
}

Response:

{
  "action": "BLOCK",
  "confidence": 0.98,
  "risk": 0.95,
  "violations": ["policy_conflict"],
  "reason": "String explanation of the decision",
  "authorized": false
}

Production Roadmap

  - Semantic Caching: Integration with Redis for sub-millisecond response on
    repeated patterns.
  - Observability: OpenTelemetry integration for real-time risk-per-request
    tracking.
  - External Policy Engine: Migration from hardcoded prompts to a Policy-as-Code
    (PaC) backend.

Security Disclaimer

This system serves as a deterministic control layer. While it significantly
reduces the attack surface, it is a pro-safety heuristic tool and should be part
of a broader "defense-in-depth" strategy for agentic systems.

License

MIT License.

