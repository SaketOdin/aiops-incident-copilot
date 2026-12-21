"""Deterministic expansion of a ``Scenario`` into telemetry (synthetic data, seeded)."""

from __future__ import annotations

import random
import zlib
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from aic.domain import Alert, Deploy, LogLine, ServiceInfo
from aic.scenarios.model import NOW_OFFSET_MIN, T0, WINDOW_START_MIN, MetricSpec, Scenario

APP_METRICS: dict[str, float] = {
    "http_5xx_rate": 0.002,
    "latency_p99_ms": 160.0,
    "cpu_util": 0.35,
    "memory_mb": 520.0,
    "restarts": 0.0,
    "rps": 120.0,
}
DATASTORE_METRICS: dict[str, float] = {
    "cpu_util": 0.30,
    "connections": 60.0,
    "disk_used_pct": 55.0,
    "latency_p99_ms": 8.0,
}
PLATFORM_METRICS: dict[str, float] = {"cpu_util": 0.2, "restarts": 0.0}
# counters / exact signals that should not get noise on top
NOISELESS = {"restarts", "cert_days_remaining", "db_pool_max", "replicas_ready"}

BACKGROUND_INFO = [
    "GET /healthz 200 in {n}ms",
    "request completed status=200 route=/api/v1/{route} duration_ms={n}",
    "cache hit ratio report: {n}%",
]
BACKGROUND_WARN = [
    "slow request route=/api/v1/{route} duration_ms={slow}",
    "retrying idempotent request (attempt 1)",
]
BACKGROUND_ERROR = ["client closed request: context canceled"]
ROUTES = ["items", "cart", "users", "search", "orders"]


def _rng(*parts: object) -> random.Random:
    return random.Random(zlib.crc32("|".join(map(str, parts)).encode()))


def minute_ts(minute: int) -> datetime:
    return T0 + timedelta(minutes=minute)


def _shape_value(spec: MetricSpec, m: int) -> float:
    base, to = spec.baseline, spec.to if spec.to is not None else spec.baseline
    if spec.shape == "flat" or m < spec.at:
        return base
    if spec.shape == "step":
        return to
    if spec.shape == "ramp":
        span = max(1, NOW_OFFSET_MIN - spec.at)
        return base + (to - base) * min(1.0, (m - spec.at) / span)
    if spec.shape == "spike":
        return to if m < spec.at + spec.duration else base
    # sawtooth: climbs to `to` over `duration` minutes, then drops back (e.g. OOM kill + restart)
    phase = (m - spec.at) % max(1, spec.duration)
    return base + (to - base) * phase / max(1, spec.duration - 1)


@dataclass
class Telemetry:
    scenario: Scenario
    now: datetime
    topology: list[ServiceInfo]
    metrics: dict[tuple[str, str], list[tuple[datetime, float]]] = field(default_factory=dict)
    logs: list[LogLine] = field(default_factory=list)
    deploys: list[Deploy] = field(default_factory=list)
    alerts: list[Alert] = field(default_factory=list)


def _metric_series(scenario: Scenario, spec: MetricSpec) -> list[tuple[datetime, float]]:
    rng = _rng(scenario.seed, spec.service, spec.metric)
    out = []
    noise = 0.0 if spec.metric in NOISELESS else spec.noise
    for m in range(WINDOW_START_MIN, NOW_OFFSET_MIN + 1):
        v = _shape_value(spec, m)
        if noise:
            v = v * (1 + rng.gauss(0, noise))
        if spec.metric.endswith(("_rate", "_util", "_ratio")):
            v = min(max(v, 0.0), 1.0)
        out.append((minute_ts(m), round(max(v, 0.0), 4)))
    return out


def _fill(template: str, rng: random.Random) -> str:
    return template.format(
        n=rng.randint(3, 90), slow=rng.randint(1200, 2600), route=rng.choice(ROUTES),
        id=f"{rng.getrandbits(32):08x}",
    )


def _emit(lines: list[LogLine], rng: random.Random, service: str, level: str, template: str,
          rate: float, start: int, end: int) -> None:
    acc = rng.random()
    for m in range(max(start, WINDOW_START_MIN), min(end, NOW_OFFSET_MIN) + 1):
        acc += rate
        count = int(acc)
        acc -= count
        for _ in range(count):
            ts = minute_ts(m) + timedelta(seconds=rng.randint(0, 59))
            lines.append(LogLine(ts=ts, service=service, level=level,  # type: ignore[arg-type]
                                 message=_fill(template, rng)))


def generate(scenario: Scenario, topology: list[ServiceInfo]) -> Telemetry:
    services = [s.model_copy(deep=True) for s in topology]
    for s in services:
        if s.name in scenario.replicas:
            s.replicas = scenario.replicas[s.name]
    tel = Telemetry(scenario=scenario, now=minute_ts(NOW_OFFSET_MIN), topology=services)

    # --- metrics: defaults per tier, overridden / extended by the scenario
    specs: dict[tuple[str, str], MetricSpec] = {}
    for s in services:
        defaults = {"app": APP_METRICS, "datastore": DATASTORE_METRICS,
                    "platform": PLATFORM_METRICS}.get(s.tier, {})
        for name, base in defaults.items():
            specs[(s.name, name)] = MetricSpec(service=s.name, metric=name, baseline=base)
    for spec in scenario.metrics:
        specs[(spec.service, spec.metric)] = spec
    for key, spec in specs.items():
        tel.metrics[key] = _metric_series(scenario, spec)
    for s in services:
        s.metrics = sorted(name for (svc, name) in specs if svc == s.name)

    # --- logs: background chatter for every app service + the scenario's signal lines
    for s in services:
        if s.tier != "app":
            continue
        rng = _rng(scenario.seed, s.name, "logs")
        for t in BACKGROUND_INFO:
            _emit(tel.logs, rng, s.name, "info", t, 0.5, WINDOW_START_MIN, NOW_OFFSET_MIN)
        for t in BACKGROUND_WARN:
            _emit(tel.logs, rng, s.name, "warn", t, 0.05, WINDOW_START_MIN, NOW_OFFSET_MIN)
        for t in BACKGROUND_ERROR:
            _emit(tel.logs, rng, s.name, "error", t, 0.02, WINDOW_START_MIN, NOW_OFFSET_MIN)
    for i, log_spec in enumerate(scenario.logs):
        rng = _rng(scenario.seed, "signal", i)
        _emit(tel.logs, rng, log_spec.service, log_spec.level, log_spec.template, log_spec.rate,
              log_spec.start, log_spec.end)
    tel.logs.sort(key=lambda line: line.ts)

    # --- deploys and alerts
    for i, d in enumerate(scenario.deploys):
        tel.deploys.append(Deploy(
            id=f"dep-{scenario.seed}-{i}", service=d.service, version=d.version,
            previous_version=d.previous, ts=minute_ts(d.minutes), author=d.author, change=d.change,
            kind=d.kind,
        ))
    for i, a in enumerate(scenario.alerts):
        tel.alerts.append(Alert(
            fingerprint=f"{zlib.crc32(f'{scenario.id}|{i}'.encode()):08x}", alertname=a.alertname,
            service=a.service, severity=a.severity, env=scenario.env, starts_at=minute_ts(a.minutes),
            summary=a.summary or f"{a.alertname} on {a.service}",
            labels={"alertname": a.alertname, "service": a.service, "severity": a.severity,
                    "env": scenario.env, "aic_scenario": scenario.id},
        ))
    return tel

