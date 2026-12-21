"""SQLite incident store with a hash-chained, append-only audit log.

One connection guarded by a lock: the API runs investigations in worker threads and SSE readers
poll concurrently. Incidents and actions are stored as JSON documents (the aggregate is small);
events and audit entries are rows so they can be read incrementally.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from typing import Any

from aic.domain import ActionRequest, Incident, StepEvent, utcnow

SCHEMA = """
CREATE TABLE IF NOT EXISTS incidents (
    id TEXT PRIMARY KEY, group_key TEXT NOT NULL, status TEXT NOT NULL, created_at TEXT NOT NULL,
    doc TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS ix_incidents_group ON incidents(group_key);
CREATE TABLE IF NOT EXISTS events (
    incident_id TEXT NOT NULL, seq INTEGER NOT NULL, doc TEXT NOT NULL, PRIMARY KEY (incident_id, seq));
CREATE TABLE IF NOT EXISTS actions (
    id TEXT PRIMARY KEY, incident_id TEXT NOT NULL, status TEXT NOT NULL, doc TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS ix_actions_incident ON actions(incident_id);
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT, incident_id TEXT NOT NULL, ts TEXT NOT NULL, kind TEXT NOT NULL,
    actor TEXT NOT NULL, data TEXT NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS ix_audit_incident ON audit(incident_id);
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit
    BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit
    BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
"""

GENESIS = "0" * 64
OPEN_STATUSES = ("open", "investigating", "awaiting_approval", "investigated")


def audit_hash(prev_hash: str, incident_id: str, ts: str, kind: str, actor: str, data: str) -> str:
    payload = "\x1f".join([prev_hash, incident_id, ts, kind, actor, data])
    return hashlib.sha256(payload.encode()).hexdigest()


def verify_chain(entries: list[dict[str, Any]]) -> bool:
    prev = GENESIS
    for e in entries:
        data = json.dumps(e["data"], sort_keys=True, default=str)
        if e["prev_hash"] != prev or audit_hash(prev, e["incident_id"], e["ts"], e["kind"], e["actor"],
                                                data) != e["hash"]:
            return False
        prev = e["hash"]
    return True


class SqliteIncidentStore:
    def __init__(self, path: str) -> None:
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._lock = threading.Lock()
        with self._lock:
            if path != ":memory:":
                self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.executescript(SCHEMA)
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # ------------------------------------------------------------ incidents
    def save_incident(self, incident: Incident) -> None:
        # events live in their own table; don't duplicate them in the document
        doc = incident.model_dump_json(exclude={"events"})
        with self._lock:
            self._conn.execute(
                "INSERT INTO incidents(id, group_key, status, created_at, doc) VALUES (?,?,?,?,?) "
                "ON CONFLICT(id) DO UPDATE SET status=excluded.status, doc=excluded.doc",
                (incident.id, incident.group_key, incident.status.value, incident.created_at.isoformat(), doc),
            )
            self._conn.commit()

    def _load(self, row: sqlite3.Row | None) -> Incident | None:
        if row is None:
            return None
        inc = Incident.model_validate_json(row["doc"])
        inc.events = self.events_since(inc.id, 0, _locked=True)
        return inc

    def get_incident(self, incident_id: str) -> Incident | None:
        with self._lock:
            row = self._conn.execute("SELECT doc FROM incidents WHERE id=?", (incident_id,)).fetchone()
            return self._load(row)

    def find_open_by_group(self, group_key: str) -> Incident | None:
        marks = ",".join("?" * len(OPEN_STATUSES))
        with self._lock:
            row = self._conn.execute(
                f"SELECT doc FROM incidents WHERE group_key=? AND status IN ({marks}) "
                "ORDER BY created_at DESC LIMIT 1", (group_key, *OPEN_STATUSES)).fetchone()
            return self._load(row)

    def list_incidents(self, limit: int = 50) -> list[Incident]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT doc FROM incidents ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
            return [Incident.model_validate_json(r["doc"]) for r in rows]

    # ------------------------------------------------------------ events (SSE source)
    def append_event(self, incident_id: str, event: StepEvent) -> None:
        with self._lock:
            self._conn.execute("INSERT INTO events(incident_id, seq, doc) VALUES (?,?,?)",
                               (incident_id, event.seq, event.model_dump_json()))
            self._conn.commit()

    def events_since(self, incident_id: str, seq: int, _locked: bool = False) -> list[StepEvent]:
        def read() -> list[StepEvent]:
            rows = self._conn.execute(
                "SELECT doc FROM events WHERE incident_id=? AND seq>? ORDER BY seq", (incident_id, seq)
            ).fetchall()
            return [StepEvent.model_validate_json(r["doc"]) for r in rows]

        if _locked:
            return read()
        with self._lock:
            return read()

    # ------------------------------------------------------------ actions
    def save_action(self, action: ActionRequest) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO actions(id, incident_id, status, doc) VALUES (?,?,?,?) "
                "ON CONFLICT(id) DO UPDATE SET status=excluded.status, doc=excluded.doc",
                (action.id, action.incident_id, action.status.value, action.model_dump_json()),
            )
            self._conn.commit()

    def get_action(self, action_id: str) -> ActionRequest | None:
        with self._lock:
            row = self._conn.execute("SELECT doc FROM actions WHERE id=?", (action_id,)).fetchone()
        return ActionRequest.model_validate_json(row["doc"]) if row else None

    def list_actions(self, incident_id: str) -> list[ActionRequest]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT doc FROM actions WHERE incident_id=? ORDER BY rowid", (incident_id,)).fetchall()
        return [ActionRequest.model_validate_json(r["doc"]) for r in rows]

    # ------------------------------------------------------------ audit
    def append_audit(self, incident_id: str, kind: str, actor: str, data: dict[str, Any]) -> None:
        ts = utcnow().isoformat()
        payload = json.dumps(data, sort_keys=True, default=str)
        with self._lock:
            row = self._conn.execute(
                "SELECT hash FROM audit WHERE incident_id=? ORDER BY id DESC LIMIT 1", (incident_id,)
            ).fetchone()
            prev = row["hash"] if row else GENESIS
            h = audit_hash(prev, incident_id, ts, kind, actor, payload)
            self._conn.execute(
                "INSERT INTO audit(incident_id, ts, kind, actor, data, prev_hash, hash) VALUES (?,?,?,?,?,?,?)",
                (incident_id, ts, kind, actor, payload, prev, h),
            )
            self._conn.commit()

    def audit_entries(self, incident_id: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT incident_id, ts, kind, actor, data, prev_hash, hash FROM audit "
                "WHERE incident_id=? ORDER BY id", (incident_id,)).fetchall()
        return [{**dict(r), "data": json.loads(r["data"])} for r in rows]
