from __future__ import annotations

from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

_CURRENCY_EXPONENTS = {
    "BHD": 3, "CLF": 4, "JPY": 0, "KRW": 0, "VND": 0,
    "EUR": 2, "GBP": 2, "USD": 2, "CAD": 2, "AUD": 2, "CHF": 2,
}


def parse_money(value: object, currency: str) -> Decimal:
    if isinstance(value, bool) or not isinstance(value, (str, int, float, Decimal)):
        raise ValueError("amount must be a decimal number")
    try:
        amount = Decimal(str(value))
    except (InvalidOperation, ValueError) as exc:
        raise ValueError("amount must be a valid decimal number") from exc
    if not amount.is_finite() or amount < 0:
        raise ValueError("amount must be finite and non-negative")
    exponent = _CURRENCY_EXPONENTS.get(currency.upper())
    if exponent is None:
        raise ValueError("unsupported ISO currency")
    if amount.as_tuple().exponent < -exponent:
        raise ValueError(f"{currency.upper()} supports at most {exponent} fractional digits")
    return amount


class MoneyLimit(BaseModel):
    currency: str = Field(pattern=r"^[A-Z]{3}$")
    maximum: Decimal = Field(ge=Decimal("0"))

    model_config = ConfigDict(extra="forbid", frozen=True)

    @field_validator("maximum")
    @classmethod
    def finite_maximum(cls, value: Decimal) -> Decimal:
        if not value.is_finite():
            raise ValueError("maximum must be finite")
        return value

    @model_validator(mode="after")
    def valid_currency_precision(self) -> "MoneyLimit":
        parse_money(self.maximum, self.currency)
        return self


class PolicyDocument(BaseModel):
    policy_id: str = Field(min_length=1, max_length=128)
    version: str = Field(min_length=1, max_length=64)
    tenant_id: str = Field(min_length=1, max_length=128)
    effective_at: datetime
    expires_at: datetime | None = None
    status: Literal["active", "inactive", "revoked"] = "active"
    allowed_tools: frozenset[str]
    allowed_actions: frozenset[str] = Field(default_factory=frozenset)
    allowed_resources: frozenset[str] = Field(default_factory=frozenset)
    allowed_roles: frozenset[str]
    amount_limits: dict[str, MoneyLimit] = Field(default_factory=dict)
    currencies: frozenset[str] = Field(default_factory=frozenset)
    required_arguments: dict[str, frozenset[str]] = Field(default_factory=dict)
    required_approvals: frozenset[str] = Field(default_factory=frozenset)
    escalation_rules: tuple[str, ...] = ()
    requires_additional_approval: bool = False

    model_config = ConfigDict(extra="forbid", frozen=True)

    @field_validator("effective_at", "expires_at")
    @classmethod
    def timezone_aware(cls, value: datetime | None) -> datetime | None:
        if value is not None and value.tzinfo is None:
            raise ValueError("policy timestamps must include a timezone")
        return value

    @field_validator("currencies")
    @classmethod
    def supported_currencies(cls, values: frozenset[str]) -> frozenset[str]:
        if any(currency not in _CURRENCY_EXPONENTS for currency in values):
            raise ValueError("policy contains an unsupported currency")
        return values

    def is_active(self, now: datetime | None = None) -> bool:
        current = now or datetime.now(timezone.utc)
        return (
            self.status == "active"
            and self.effective_at <= current
            and (self.expires_at is None or current < self.expires_at)
        )

    def permits_amount(self, amount: object, currency: str) -> bool:
        try:
            parsed = parse_money(amount, currency)
        except ValueError:
            return False
        limit = self.amount_limits.get(currency)
        return currency in self.currencies and limit is not None and parsed <= limit.maximum
