"""Application service: alert intake, incident lifecycle, investigation, replay."""

from __future__ import annotations

import hashlib
from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field

from aic.agent.investigator import Investigator
from aic.domain import Alert, Incident, IncidentStatus
from aic.observability import ALERTS_RECEIVED
from aic.ports import EnvironmentFactory, IncidentStore

SEVERITY_ORDER = {"critical": 0, "page": 0, "error": 1, "warning": 2, "info": 3}


# ---------------------------------------------------------------- Alertmanager webhook (v4)
class AMAlert(BaseModel):
    status: str = "firing"
    labels: dict[str, str]
    annotations: dict[str, str] = Field(default_factory=dict)
    startsAt: datetime  # noqa: N815 - Alertmanager field name
    endsAt: datetime | None = None  # noqa: N815
    fingerprint: str = ""
    generatorURL: str = ""  # noqa: N815


class AlertmanagerPayload(BaseModel):
    version: str = "4"
    groupKey: str  # noqa: N815
    status: str = "firing"
    receiver: str = ""
    groupLabels: dict[str, str] = Field(default_factory=dict)  # noqa: N815
    commonLabels: dict[str, str] = Field(default_factory=dict)  # noqa: N815
    alerts: list[AMAlert]


def normalise_alert(a: AMAlert) -> Alert:
    labels = a.labels
    fp = a.fingerprint or hashlib.sha256(repr(sorted(labels.items())).encode()).hexdigest()[:16]
    return Alert(
        fingerprint=fp, status="resolved" if a.status == "resolved" else "firing",
        alertname=labels.get("alertname", "unknown"),
        service=labels.get("service") or labels.get("app") or labels.get("job", "unknown"),
        severity=labels.get("severity", "warning"), env=labels.get("env", "prod"),
        summary=a.annotations.get("summary", a.annotations.get("description", "")),
        starts_at=a.startsAt, labels=labels,
    )


def alertmanager_payload(alerts: list[Alert], group_key: str) -> dict[str, Any]:
    """Render alerts back into the webhook format (used by the CLI and tests to drive the API)."""
    return {
        "version": "4", "groupKey": group_key, "status": "firing", "receiver": "aic",
        "groupLabels": {}, "commonLabels": {},
        "alerts": [{"status": a.status, "labels": a.labels, "annotations": {"summary": a.summary},
                    "startsAt": a.starts_at.isoformat(), "endsAt": None, "fingerprint": a.fingerprint,
                    "generatorURL": ""} for a in alerts],
    }


class IncidentService:
    def __init__(self, store: IncidentStore, envs: EnvironmentFactory, investigator: Investigator) -> None:
        self.store = store
        self.envs = envs
        self.investigator = investigator

    def ingest(self, payload: AlertmanagerPayload) -> tuple[Incident | None, bool]:
        """Returns (incident, needs_investigation). Resolved-only payloads create nothing."""
        alerts = [normalise_alert(a) for a in payload.alerts]
        for a in alerts:
            ALERTS_RECEIVED.labels(a.status).inc()
        firing = [a for a in alerts if a.status == "firing"]
        existing = self.store.find_open_by_group(payload.groupKey)
        if existing is not None:
            known = {a.fingerprint for a in existing.alerts}
            new = [a for a in firing if a.fingerprint not in known]
            if new:
                existing.alerts.extend(new)
                self.store.save_incident(existing)
                self.store.append_audit(existing.id, "alerts_merged", "alertmanager",
                                        {"fingerprints": [a.fingerprint for a in new]})
            return existing, False
        if not firing:
            return None, False
        return self.open_incident(firing, payload.groupKey), True

    def open_incident(self, alerts: list[Alert], group_key: str) -> Incident:
        alerts = sorted(alerts, key=lambda a: (a.starts_at, SEVERITY_ORDER.get(a.severity, 9)))
        primary = alerts[0]
        _, scenario_id = self.envs.for_alerts(alerts)
        incident = Incident(
            group_key=group_key, env=primary.env, service=primary.service, alerts=alerts,
            title=f"{primary.alertname} on {primary.service}"
                  + (f" (+{len(alerts) - 1} more alerts)" if len(alerts) > 1 else ""),
            scenario_id=scenario_id,
        )
        self.store.save_incident(incident)
        self.store.append_audit(incident.id, "incident_opened", "alertmanager", {
            "group_key": group_key, "alerts": [a.model_dump(mode="json") for a in alerts]})
        return incident

    def investigate(self, incident_id: str) -> Incident:
        incident = self.store.get_incident(incident_id)
        if incident is None:
            raise KeyError(incident_id)
        if incident.status not in (IncidentStatus.OPEN,):
            return incident
        env, _ = self.envs.for_alerts(incident.alerts)
        return self.investigator.run(incident, env)

    def replay(self, alerts: list[Alert], group_key: str) -> Incident:
        incident = self.open_incident(alerts, group_key)
        return self.investigate(incident.id)
