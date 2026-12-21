"""Model-side failures. The investigator turns these into a FAILED incident, never a crash."""

from __future__ import annotations


class ModelError(Exception):
    pass


class ModelRefusal(ModelError):
    def __init__(self, category: str | None = None) -> None:
        super().__init__(f"model declined the request (category={category})")
        self.category = category


class ModelTruncated(ModelError):
    pass
