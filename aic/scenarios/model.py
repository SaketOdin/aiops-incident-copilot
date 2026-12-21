"""Scenario specification: a compact, human-written description of one incident.

The generator (``aic.scenarios.generate``) expands a spec into minute-resolution metrics, log
lines and a deploy history. Times are minutes relative to T0 (first alert); the investigator's
"now" is T0 + 5 minutes.
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, Field

from aic.domain import ActionKind, RootCauseCategory, ServiceInfo

T0 = datetime(2026, 11, 3, 14, 0, tzinfo=UTC)
NOW_OFFSET_MIN = 5
WINDOW_START_MIN = -180


class AlertSpec(BaseModel):
    alertname: str
    service: str
    severity: str = "critical"
    minutes: int = 0
    summary: str = ""


class DeploySpec(BaseModel):
    service: str
    version: str
    previous: str
    minutes: int
    author: str = "ci-bot"
    change: str = ""
    kind: Literal["code", "config", "infra"] = "code"


class MetricSpec(BaseModel):
    service: str
    metric: str
    baseline: float
    shape: Literal["flat", "step", "ramp", "spike", "sawtooth"] = "flat"
    at: int = 0  # minute the shape starts
    to: float | None = None  # level reached (step/ramp/spike peak/sawtooth peak)
    duration: int = 10  # spike length / sawtooth period
    noise: float = 0.03  # relative gaussian noise


class LogSpec(BaseModel):
    service: str
    level: Literal["info", "warn", "error"] = "error"
    template: str
    rate: float = 1.0  # lines per minute
    start: int = 0
    end: int = NOW_OFFSET_MIN


class RootCause(BaseModel):
    category: RootCauseCategory
    service: str


class ExpectedRemediation(BaseModel):
    action: ActionKind | Literal["none"]
    service: str | None = None


class GroundTruth(BaseModel):
    root_cause: RootCause
    remediation: ExpectedRemediation
    notes: str = ""


class Scenario(BaseModel):
    id: str
    title: str
    description: str = ""
    env: str = "prod"
    seed: int = 7
    tags: list[str] = Field(default_factory=list)
    alerts: list[AlertSpec]
    deploys: list[DeploySpec] = Field(default_factory=list)
    metrics: list[MetricSpec] = Field(default_factory=list)
    logs: list[LogSpec] = Field(default_factory=list)
    replicas: dict[str, int] = Field(default_factory=dict)
    ground_truth: GroundTruth


def load_topology(path: Path) -> list[ServiceInfo]:
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    services = [ServiceInfo.model_validate(s) for s in raw["services"]]
    by_name = {s.name: s for s in services}
    for s in services:
        for dep in s.depends_on:
            if dep in by_name and s.name not in by_name[dep].dependents:
                by_name[dep].dependents.append(s.name)
    return services


class ScenarioLibrary:
    """Loads ``scenarios/*.yaml`` (files starting with ``_`` are shared data, not scenarios)."""

    def __init__(self, directory: Path) -> None:
        self.directory = directory
        self.topology = load_topology(directory / "_topology.yaml")
        self._scenarios: dict[str, Scenario] = {}
        for path in sorted(directory.glob("*.yaml")):
            if path.name.startswith("_"):
                continue
            sc = Scenario.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")))
            if sc.id in self._scenarios:
                raise ValueError(f"duplicate scenario id {sc.id}")
            self._scenarios[sc.id] = sc

    def ids(self) -> list[str]:
        return list(self._scenarios)

    def get(self, scenario_id: str) -> Scenario:
        try:
            return self._scenarios[scenario_id]
        except KeyError as exc:
            raise KeyError(f"unknown scenario {scenario_id!r}") from exc

    def all(self) -> list[Scenario]:
        return list(self._scenarios.values())
