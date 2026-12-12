from __future__ import annotations

import os
from datetime import datetime
from decimal import Decimal

from src.verifier.policy_models import MoneyLimit, PolicyDocument
from src.verifier.policy_store import SQLitePolicyRegistry


def main() -> None:
    database_path = os.environ.get("BEHAVIORAL_VERIFIER_POLICY_DB", "/data/policies.sqlite3")
    policy = PolicyDocument(
        policy_id=os.environ["HYPSTAR_POLICY_ID"],
        version=os.environ["HYPSTAR_POLICY_VERSION"],
        tenant_id=os.environ["HYPSTAR_TENANT_ID"],
        effective_at=datetime.fromisoformat(
            os.getenv("HYPSTAR_POLICY_EFFECTIVE_AT", "2025-01-01T00:00:00+00:00")
        ),
        allowed_tools=frozenset({"refund"}),
        allowed_roles=frozenset({"finance"}),
        currencies=frozenset({"USD"}),
        amount_limits={
            "USD": MoneyLimit(
                currency="USD",
                maximum=Decimal(os.getenv("HYPSTAR_MAX_REFUND_USD", "1000.00")),
            )
        },
        required_arguments={"refund": frozenset({"ticket_id", "amount", "currency"})},
    )
    registry = SQLitePolicyRegistry(database_path)
    try:
        registry.put(policy)
    finally:
        registry.close()


if __name__ == "__main__":
    main()
