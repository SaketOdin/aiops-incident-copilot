"""Ports: the interfaces the core depends on. Adapters live in ``aic.adapters`` / ``aic.llm``."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any, Protocol

from aic.domain import (
    ActionRequest,
    Alert,
    Deploy,
    ExecutionResult,
    Incident,
    LogQueryResult,
    MetricQueryResult,
    ModelTurn,
    RemediationAction,
    RunbookHit,
    ServiceInfo,
    StepEvent,
    ToolResult,
    ToolSpec,
)


# ---------------------------------------------------------------- read-only telemetry
class LogStore(Protocol):
    """Loki-style log query port."""

    def query(self, service: str, query: str, level: str, since_minutes: int) -> LogQueryResult: ...


class MetricStore(Protocol):
    """Prometheus-style range query port."""

    def query(self, service: str, metric: str, since_minutes: int) -> MetricQueryResult: ...


class DeployLog(Protocol):
    """Recent deploys / changes from git or CI."""

    def recent(self, since_minutes: int, service: str | None) -> list[Deploy]: ...


class Topology(Protocol):
    def get(self, service: str) -> ServiceInfo | None: ...

    def services(self) -> list[ServiceInfo]: ...


class RunbookStore(Protocol):
    def search(self, query: str, k: int) -> list[RunbookHit]: ...


@dataclass
class Environment:
    """Everything the investigator may *read* for one incident, pinned to a point in time."""

    now: datetime
    logs: LogStore
    metrics: MetricStore
    deploys: DeployLog
    topology: Topology


class EnvironmentFactory(Protocol):
    def for_alerts(self, alerts: list[Alert]) -> tuple[Environment, str | None]:
        """Return the environment for these alerts and, when replaying, the scenario id."""
        ...


# ---------------------------------------------------------------- side effects
class Executor(Protocol):
    """Runs an *approved* remediation. Only ``ApprovalService`` holds a reference to it."""

    def execute(self, action: RemediationAction, namespace: str, dry_run: bool) -> ExecutionResult: ...


class IncidentStore(Protocol):
    def save_incident(self, incident: Incident) -> None: ...

    def get_incident(self, incident_id: str) -> Incident | None: ...

    def find_open_by_group(self, group_key: str) -> Incident | None: ...

    def list_incidents(self, limit: int) -> list[Incident]: ...

    def append_event(self, incident_id: str, event: StepEvent) -> None: ...

    def events_since(self, incident_id: str, seq: int) -> list[StepEvent]: ...

    def save_action(self, action: ActionRequest) -> None: ...

    def get_action(self, action_id: str) -> ActionRequest | None: ...

    def list_actions(self, incident_id: str) -> list[ActionRequest]: ...

    def append_audit(self, incident_id: str, kind: str, actor: str, data: dict[str, Any]) -> None: ...

    def audit_entries(self, incident_id: str) -> list[dict[str, Any]]: ...


# ---------------------------------------------------------------- reasoning model
@dataclass
class IncidentBrief:
    incident_id: str
    env: str
    service: str
    title: str
    alerts: list[Alert]
    now: datetime


class InvestigationSession(Protocol):
    def next_turn(self) -> ModelTurn: ...

    def add_tool_results(self, results: list[ToolResult]) -> None: ...

    def add_note(self, text: str) -> None:
        """Inject an operator/system note (e.g. 'budget nearly exhausted') before the next turn."""
        ...


class ReasoningModel(Protocol):
    name: str

    def start(self, brief: IncidentBrief, tools: list[ToolSpec]) -> InvestigationSession: ...
