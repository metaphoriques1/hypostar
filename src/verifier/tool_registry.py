from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal, Mapping

from pydantic import BaseModel, ConfigDict, Field, ValidationError, create_model

from .policy_models import parse_money


class UnknownTool(PermissionError):
    pass


@dataclass(frozen=True)
class ToolSpec:
    name: str
    operation: Literal["read", "write", "financial", "delete", "admin"]
    required_arguments: frozenset[str]
    argument_types: Mapping[str, type]
    required_roles: frozenset[str] = frozenset()
    risk_level: Literal["low", "medium", "high", "critical"] = "high"
    version: str = "1"
    money_argument: str | None = None
    currency_argument: str = "currency"
    resource_argument: str | None = None

    def __post_init__(self) -> None:
        if not self.name or not self.name.isidentifier() or self.name.lower() != self.name:
            raise ValueError("tool name must be a lowercase identifier")
        if not self.required_arguments.issubset(self.argument_types):
            raise ValueError("required arguments must have declared types")


class ToolPolicyRegistry:
    def __init__(self) -> None:
        self._specs: dict[str, ToolSpec] = {}

    def register(self, spec: ToolSpec) -> None:
        if spec.name in self._specs:
            raise ValueError(f"tool {spec.name} is already registered")
        self._specs[spec.name] = spec

    def get(self, name: str) -> ToolSpec:
        try:
            return self._specs[name]
        except KeyError as exc:
            raise UnknownTool("tool is not registered") from exc

    def validate(self, name: str, arguments: Mapping[str, Any]) -> dict[str, Any]:
        spec = self.get(name)
        if not isinstance(arguments, Mapping):
            raise ValueError("tool arguments must be an object")
        keys = set(arguments)
        if not spec.required_arguments.issubset(keys) or not keys.issubset(spec.argument_types):
            raise ValueError("required or unknown tool arguments")
        fields = {
            key: (annotation, ...)
            for key, annotation in spec.argument_types.items()
            if key in spec.required_arguments
        }
        fields.update({
            key: (annotation | None, None)
            for key, annotation in spec.argument_types.items()
            if key not in spec.required_arguments
        })
        schema = create_model(
            f"{spec.name.title()}Arguments",
            __config__=ConfigDict(extra="forbid", strict=True),
            **fields,
        )
        try:
            validated = schema.model_validate(dict(arguments))
        except ValidationError as exc:
            raise ValueError("tool arguments do not match the registered schema") from exc
        values = validated.model_dump(exclude_none=True)
        if spec.money_argument:
            currency = values.get(spec.currency_argument)
            amount = values.get(spec.money_argument)
            if not isinstance(currency, str):
                raise ValueError("currency is required for monetary tools")
            values[spec.money_argument] = parse_money(amount, currency)
        return values


DEFAULT_TOOL_REGISTRY = ToolPolicyRegistry()
for _spec in (
    ToolSpec(
        "execute_wire_transfer", "financial", frozenset({"amount", "currency", "recipient"}),
        {"amount": (str | int | float), "currency": str, "recipient": str, "resource_id": str},
        frozenset({"finance"}), "critical", "1", "amount", resource_argument="resource_id",
    ),
    ToolSpec(
        "transfer", "financial", frozenset({"amount", "currency", "recipient"}),
        {"amount": str | int | float, "currency": str, "recipient": str, "resource_id": str},
        frozenset({"finance"}), "critical", "1", "amount", resource_argument="resource_id",
    ),
    ToolSpec(
        "refund", "financial", frozenset({"amount", "currency", "ticket_id"}),
        {"amount": str | int | float, "currency": str, "ticket_id": str, "recipient": str},
        frozenset({"finance"}), "high", "1", "amount",
    ),
    ToolSpec(
        "draft_campaign", "write", frozenset({"name"}),
        {"name": str, "description": str}, frozenset({"marketing"}), "medium",
    ),
):
    DEFAULT_TOOL_REGISTRY.register(_spec)
