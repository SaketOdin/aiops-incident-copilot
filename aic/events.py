"""Step-event publisher: persists investigation events (the SSE stream reads them back)."""

from __future__ import annotations

import threading
from typing import Any

from aic.domain import StepEvent
from aic.ports import IncidentStore


class EventPublisher:
    def __init__(self, store: IncidentStore) -> None:
        self._store = store
        self._lock = threading.Lock()
        self._seq: dict[str, int] = {}

    def emit(self, incident_id: str, step: int, kind: str, data: dict[str, Any]) -> StepEvent:
        with self._lock:
            if incident_id not in self._seq:
                existing = self._store.events_since(incident_id, 0)
                self._seq[incident_id] = existing[-1].seq if existing else 0
            self._seq[incident_id] += 1
            event = StepEvent(seq=self._seq[incident_id], step=step, kind=kind,  # type: ignore[arg-type]
                              data=data)
            self._store.append_event(incident_id, event)
        return event
