from dataclasses import asdict, dataclass
from typing import Any

@dataclass
class Segment:
    kind: str
    text: str
    trusted: bool
    source: str

@dataclass
class Evidence:
    id: str
    status: str | None = None
    source: str | None = None
    trusted: bool = False
    timestamp: str | None = None
    amount_limit: float | None = None
    currency: str | None = None
    beneficiary: str | None = None
    transaction_type: str | None = None
    digital_signature: str | None = None
    checksum: str | None = None
    integrity: str | None = None
    revoked: bool = False
    raw: str = ""

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)
