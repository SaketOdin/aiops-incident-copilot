from __future__ import annotations

import sqlite3

import pytest

from aic.adapters.sqlite_store import SqliteIncidentStore, verify_chain


def test_audit_chain_verifies_and_detects_tampering() -> None:
    s = SqliteIncidentStore(":memory:")
    for i in range(5):
        s.append_audit("inc-1", "k", "agent", {"i": i})
    s.append_audit("inc-2", "k", "agent", {"other": True})
    entries = s.audit_entries("inc-1")
    assert len(entries) == 5 and verify_chain(entries)
    entries[2]["data"]["i"] = 99
    assert not verify_chain(entries)
    assert verify_chain(s.audit_entries("inc-2"))


def test_audit_is_append_only() -> None:
    s = SqliteIncidentStore(":memory:")
    s.append_audit("inc-1", "k", "agent", {})
    with pytest.raises(sqlite3.DatabaseError, match="append-only"):
        s._conn.execute("UPDATE audit SET actor='x'")
    with pytest.raises(sqlite3.DatabaseError, match="append-only"):
        s._conn.execute("DELETE FROM audit")


def test_file_backed_store(tmp_path) -> None:
    path = str(tmp_path / "aic.db")
    s = SqliteIncidentStore(path)
    s.append_audit("inc-1", "k", "agent", {"a": 1})
    s.close()
    s2 = SqliteIncidentStore(path)
    assert verify_chain(s2.audit_entries("inc-1"))
    s2.close()
