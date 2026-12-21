"""Replay adapters: serve a generated scenario through the same ports a live stack would use."""

from __future__ import annotations

import re
from datetime import timedelta
from functools import lru_cache

from aic.domain import (
    Alert,
    Deploy,
    LogPattern,
    LogQueryResult,
    MetricPoint,
    MetricQueryResult,
    ServiceInfo,
)
from aic.ports import Environment
from aic.scenarios.generate import Telemetry, generate
from aic.scenarios.model import ScenarioLibrary

_HEX = re.compile(r"\b(?:0x)?[0-9a-f]{8,}\b", re.IGNORECASE)
_NUM = re.compile(r"\d+")
LEVEL_ORDER = {"debug": 0, "info": 1, "warn": 2, "error": 3}


def normalise(message: str) -> str:
    """Loki-pattern-style grouping key: numbers and hex ids become <n>."""
    return _NUM.sub("<n>", _HEX.sub("<id>", message))


class ReplayLogStore:
    def __init__(self, tel: Telemetry) -> None:
        self._tel = tel

    def query(self, service: str, query: str, level: str, since_minutes: int) -> LogQueryResult:
        start = self._tel.now - timedelta(minutes=since_minutes)
        alternatives = [q.strip().lower() for q in query.split("|") if q.strip()]
        min_level = LEVEL_ORDER.get(level, 0) if level != "any" else 0
        groups: dict[str, LogPattern] = {}
        total = 0
        for line in self._tel.logs:
            if line.service != service or line.ts < start or line.ts > self._tel.now:
                continue
            if LEVEL_ORDER[line.level] < min_level:
                continue
            if alternatives and not any(a in line.message.lower() for a in alternatives):
                continue
            total += 1
            key = f"{line.level}|{normalise(line.message)}"
            if key in groups:
                g = groups[key]
                g.count += 1
                g.last_seen = line.ts
            else:
                groups[key] = LogPattern(message=line.message, level=line.level, count=1,
                                         first_seen=line.ts, last_seen=line.ts)
        patterns = sorted(groups.values(), key=lambda g: (-g.count, g.first_seen))[:8]
        return LogQueryResult(service=service, query=query, level=level, since_minutes=since_minutes,
                              total_matches=total, patterns=patterns)


class ReplayMetricStore:
    def __init__(self, tel: Telemetry) -> None:
        self._tel = tel

    def query(self, service: str, metric: str, since_minutes: int) -> MetricQueryResult:
        series = self._tel.metrics.get((service, metric))
        if series is None:
            available = sorted(m for (s, m) in self._tel.metrics if s == service)
            return MetricQueryResult(service=service, metric=metric, since_minutes=since_minutes,
                                     points=[], available=False, available_metrics=available)
        start = self._tel.now - timedelta(minutes=since_minutes)
        points = [MetricPoint(ts=ts, value=v) for ts, v in series if start <= ts <= self._tel.now]
        return MetricQueryResult(service=service, metric=metric, since_minutes=since_minutes, points=points)


class ReplayDeployLog:
    def __init__(self, tel: Telemetry) -> None:
        self._tel = tel

    def recent(self, since_minutes: int, service: str | None) -> list[Deploy]:
        start = self._tel.now - timedelta(minutes=since_minutes)
        return [d for d in self._tel.deploys
                if start <= d.ts <= self._tel.now and (service is None or d.service == service)]


class StaticTopology:
    def __init__(self, services: list[ServiceInfo]) -> None:
        self._by_name = {s.name: s for s in services}

    def get(self, service: str) -> ServiceInfo | None:
        return self._by_name.get(service)

    def services(self) -> list[ServiceInfo]:
        return list(self._by_name.values())


def environment_for(tel: Telemetry) -> Environment:
    return Environment(now=tel.now, logs=ReplayLogStore(tel), metrics=ReplayMetricStore(tel),
                       deploys=ReplayDeployLog(tel), topology=StaticTopology(tel.topology))


class ScenarioEnvironmentFactory:
    """Picks the scenario from the ``aic_scenario`` alert label (or the configured default)."""

    def __init__(self, library: ScenarioLibrary, default_scenario: str) -> None:
        self.library = library
        self.default_scenario = default_scenario
        self._telemetry = lru_cache(maxsize=32)(self._generate)
        self._pinned: dict[str, Telemetry] = {}

    def pin(self, scenario_id: str, telemetry: Telemetry) -> None:
        """Serve this telemetry for a scenario id (e.g. the same scenario under another noise seed)."""
        self._pinned[scenario_id] = telemetry

    def _generate(self, scenario_id: str) -> Telemetry:
        return generate(self.library.get(scenario_id), self.library.topology)

    def telemetry(self, scenario_id: str) -> Telemetry:
        return self._pinned.get(scenario_id) or self._telemetry(scenario_id)

    def for_alerts(self, alerts: list[Alert]) -> tuple[Environment, str | None]:
        scenario_id = next((a.labels["aic_scenario"] for a in alerts if "aic_scenario" in a.labels),
                           self.default_scenario)
        return environment_for(self.telemetry(scenario_id)), scenario_id
