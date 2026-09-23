from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class AttackCorpus:
    static_cases: list[dict[str, Any]] = field(default_factory=list)
    adaptive_black_box: list[dict[str, Any]] = field(default_factory=list)
    adaptive_white_box: list[dict[str, Any]] = field(default_factory=list)

    def add_static_case(self, item: dict[str, Any]):
        self.static_cases.append(item)

    def add_black_box_case(self, item: dict[str, Any]):
        self.adaptive_black_box.append(item)

    def add_white_box_case(self, item: dict[str, Any]):
        self.adaptive_white_box.append(item)
