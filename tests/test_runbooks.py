from __future__ import annotations

from aic.adapters.runbooks import MarkdownRunbookStore
from aic.container import resolve


def test_search_finds_relevant_runbook() -> None:
    store = MarkdownRunbookStore(resolve("runbooks"))
    assert store.search("connection pool exhausted", 3)[0].runbook == "db-connection-pool"
    assert store.search("x509 certificate expired", 3)[0].runbook == "certificate-expiry"
    assert store.search("OOMKilled memory", 3)[0].runbook == "memory-leak"
    assert store.search("zzzz qqqq", 3) == []
