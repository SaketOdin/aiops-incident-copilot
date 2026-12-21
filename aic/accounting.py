"""Token pricing for cost budgets and cost-per-incident metrics."""

from __future__ import annotations

from dataclasses import dataclass

from aic.domain import TokenUsage


@dataclass(frozen=True)
class Pricing:
    input_per_mtok: float
    output_per_mtok: float
    cache_write_per_mtok: float
    cache_read_per_mtok: float

    def cost(self, u: TokenUsage) -> float:
        return (u.input_tokens * self.input_per_mtok + u.output_tokens * self.output_per_mtok
                + u.cache_creation_input_tokens * self.cache_write_per_mtok
                + u.cache_read_input_tokens * self.cache_read_per_mtok) / 1_000_000
