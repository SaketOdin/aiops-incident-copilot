"""Tool catalogue (strict JSON schemas) and the read-only tool implementations.

Schemas are hand-written for ``strict: true`` tool use: every property is required, objects set
``additionalProperties: false``, and numeric bounds are enforced by the pydantic input models
here rather than in the schema. Every read-only result gets an evidence id (``E1``, ``E2`` ...)
that hypotheses must cite.
"""

from __future__ import annotations

import json
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from aic.domain import ROOT_CAUSE_CATEGORIES, Evidence, MetricPoint, ToolSpec
from aic.ports import Environment, RunbookStore


def _obj(props: dict[str, Any]) -> dict[str, Any]:
    return {"type": "object", "properties": props, "required": list(props), "additionalProperties": False}


_STR = {"type": "string"}
_INT = {"type": "integer"}
_EVIDENCE = {"type": "array", "items": {"type": "string"}, "description": "Evidence ids, e.g. [\"E3\", \"E7\"]"}
_HYPOTHESIS = _obj({
    "rank": _INT,
    "category": {"type": "string", "enum": list(ROOT_CAUSE_CATEGORIES)},
    "service": {"type": "string", "description": "Service (or external dependency) that is the root cause"},
    "statement": _STR,
    "confidence": {"type": "number", "description": "0.0-1.0"},
    "evidence_ids": _EVIDENCE,
})
_TIMELINE = _obj({"ts": {"type": "string", "description": "ISO-8601 UTC"}, "event": _STR,
                  "evidence_ids": _EVIDENCE})

READ_TOOLS = {"query_logs", "query_metrics", "list_recent_deploys", "get_service_topology", "search_runbooks"}
REMEDIATION_TOOLS = {"restart_deployment", "rollback_release", "scale_replicas"}
CONTROL_TOOLS = {"update_hypotheses", "submit_findings"}


def build_tool_specs() -> list[ToolSpec]:
    rationale = {"type": "string", "description": "Why this action, in one or two sentences"}
    return [
        ToolSpec(kind="read", name="query_logs", description=(
            "Search a service's logs (Loki-style). Returns grouped message patterns with counts and "
            "first/last seen times. `query` is a case-insensitive substring; use '|' for alternatives, "
            "'' for everything. `level` is the minimum level."),
            input_schema=_obj({"service": _STR, "query": _STR,
                               "level": {"type": "string", "enum": ["any", "info", "warn", "error"]},
                               "since_minutes": _INT})),
        ToolSpec(kind="read", name="query_metrics", description=(
            "Range query for one metric of one service (Prometheus-style). Returns baseline vs recent "
            "means, the largest change point, sharp drops, and a 5-minute downsampled series. "
            "Unknown metrics return the list of available metric names."),
            input_schema=_obj({"service": _STR, "metric": _STR, "since_minutes": _INT})),
        ToolSpec(kind="read", name="list_recent_deploys", description=(
            "Deploys and config changes from CI in the last `since_minutes`. `service` '' means all."),
            input_schema=_obj({"since_minutes": _INT, "service": _STR})),
        ToolSpec(kind="read", name="get_service_topology", description=(
            "A service's tier, namespace, replicas, node pool, dependencies, dependents, "
            "available metrics, and other services sharing its node pool."),
            input_schema=_obj({"service": _STR})),
        ToolSpec(kind="read", name="search_runbooks", description="Full-text search over team runbooks.",
                 input_schema=_obj({"query": _STR})),
        ToolSpec(kind="control", name="update_hypotheses", description=(
            "Record your current ranked root-cause hypotheses. Call whenever your ranking changes. "
            "Every hypothesis must cite evidence ids returned by earlier tool results."),
            input_schema=_obj({"hypotheses": {"type": "array", "items": _HYPOTHESIS}})),
        ToolSpec(kind="control", name="submit_findings", description=(
            "Finish the investigation: summary, timeline, ranked hypotheses with evidence, and the "
            "recommended next step. Call exactly once, last."),
            input_schema=_obj({
                "summary": _STR,
                "timeline": {"type": "array", "items": _TIMELINE},
                "hypotheses": {"type": "array", "items": _HYPOTHESIS},
                "next_step": _obj({"kind": {"type": "string",
                                            "enum": ["diagnostic", "remediation", "escalate", "none"]},
                                   "description": _STR}),
            })),
        ToolSpec(kind="remediation", name="restart_deployment", description=(
            "PROPOSE a rolling restart. Does not execute: creates a request that a human must approve. "
            "May be blocked by policy or blast-radius checks."),
            input_schema=_obj({"service": _STR, "rationale": rationale, "evidence_ids": _EVIDENCE})),
        ToolSpec(kind="remediation", name="rollback_release", description=(
            "PROPOSE rolling a service back to its previous release. Does not execute: needs human approval."),
            input_schema=_obj({"service": _STR, "target_version": {
                "type": "string", "description": "Version to return to, '' for the previous one"},
                "rationale": rationale, "evidence_ids": _EVIDENCE})),
        ToolSpec(kind="remediation", name="scale_replicas", description=(
            "PROPOSE changing a deployment's replica count. Does not execute: needs human approval."),
            input_schema=_obj({"service": _STR, "replicas": _INT, "rationale": rationale,
                               "evidence_ids": _EVIDENCE})),
    ]


# ---------------------------------------------------------------- input validation models
class _In(BaseModel):
    model_config = ConfigDict(extra="forbid")


class QueryLogsIn(_In):
    service: str
    query: str
    level: Literal["any", "info", "warn", "error"]
    since_minutes: int = Field(ge=1, le=24 * 60)


class QueryMetricsIn(_In):
    service: str
    metric: str
    since_minutes: int = Field(ge=5, le=24 * 60)


class DeploysIn(_In):
    since_minutes: int = Field(ge=1, le=7 * 24 * 60)
    service: str


class TopologyIn(_In):
    service: str


class RunbooksIn(_In):
    query: str = Field(min_length=1, max_length=500)


class RestartIn(_In):
    service: str
    rationale: str
    evidence_ids: list[str]


class RollbackIn(_In):
    service: str
    target_version: str
    rationale: str
    evidence_ids: list[str]


class ScaleIn(_In):
    service: str
    replicas: int = Field(ge=0, le=1000)
    rationale: str
    evidence_ids: list[str]


INPUT_MODELS: dict[str, type[_In]] = {
    "query_logs": QueryLogsIn, "query_metrics": QueryMetricsIn, "list_recent_deploys": DeploysIn,
    "get_service_topology": TopologyIn, "search_runbooks": RunbooksIn, "restart_deployment": RestartIn,
    "rollback_release": RollbackIn, "scale_replicas": ScaleIn,
}


# ---------------------------------------------------------------- metric summary
def summarise_series(points: list[MetricPoint]) -> dict[str, Any]:
    values = [p.value for p in points]
    if not values:
        return {"points": 0}
    n = len(values)
    recent = values[-5:]
    base = values[: max(1, n - 30)] if n > 35 else values[: max(1, n // 2)]
    out: dict[str, Any] = {
        "points": n,
        "baseline_mean": round(sum(base) / len(base), 4),
        "recent_mean": round(sum(recent) / len(recent), 4),
        "min": round(min(values), 4),
        "max": round(max(values), 4),
    }
    # largest mean shift with at least 3 points on each side
    best, best_i = 0.0, -1
    for i in range(3, n - 2):
        before = sum(values[:i]) / i
        after = sum(values[i:]) / (n - i)
        shift = abs(after - before) / (abs(before) + 1e-9)
        if shift > best:
            best, best_i = shift, i
    if best_i > 0 and best > 0.3:
        before = sum(values[:best_i]) / best_i
        after = sum(values[best_i:]) / (n - best_i)
        out["change_point"] = {"ts": points[best_i].ts.isoformat(), "before_mean": round(before, 4),
                               "after_mean": round(after, 4), "relative_change": round(best, 2)}
    drops = sum(1 for a, b in zip(values, values[1:], strict=False) if a > 0 and (a - b) / a > 0.4)
    if drops:
        out["sharp_drops"] = drops
    step = max(1, n // 24)
    out["series_5m"] = [[p.ts.strftime("%H:%M"), round(p.value, 4)] for p in points[::step]][-24:]
    return out


# ---------------------------------------------------------------- read tool execution
class ToolBox:
    """Executes read-only tools against an ``Environment`` and registers evidence."""

    def __init__(self, env: Environment, runbooks: RunbookStore) -> None:
        self.env = env
        self.runbooks = runbooks
        self.evidence: list[Evidence] = []

    def known_evidence(self) -> set[str]:
        return {e.id for e in self.evidence}

    def run_read(self, name: str, raw_input: dict[str, Any], step: int) -> str:
        args = INPUT_MODELS[name].model_validate(raw_input)
        payload, summary = self._dispatch(name, args)
        ev = Evidence(id=f"E{len(self.evidence) + 1}", tool=name, input=raw_input, summary=summary, step=step)
        self.evidence.append(ev)
        return json.dumps({"evidence_id": ev.id, **payload}, default=str)

    def _dispatch(self, name: str, args: _In) -> tuple[dict[str, Any], str]:
        env = self.env
        if isinstance(args, QueryLogsIn):
            res = env.logs.query(args.service, args.query, args.level, args.since_minutes)
            data = res.model_dump(mode="json")
            top = res.patterns[0].message if res.patterns else "no matches"
            return data, f"logs {args.service} [{args.level}] '{args.query}': {res.total_matches} lines; top: {top}"
        if isinstance(args, QueryMetricsIn):
            m = env.metrics.query(args.service, args.metric, args.since_minutes)
            if not m.available:
                return ({"service": args.service, "metric": args.metric, "available": False,
                         "available_metrics": m.available_metrics},
                        f"metric {args.service}/{args.metric} not found")
            s = summarise_series(m.points)
            cp = s.get("change_point")
            desc = (f"changed {cp['before_mean']} -> {cp['after_mean']} at {cp['ts']}" if cp
                    else f"steady ~{s.get('recent_mean')}")
            return ({"service": args.service, "metric": args.metric, **s},
                    f"metric {args.service}/{args.metric}: {desc}")
        if isinstance(args, DeploysIn):
            deploys = env.deploys.recent(args.since_minutes, args.service or None)
            return ({"now": env.now.isoformat(), "deploys": [d.model_dump(mode="json") for d in deploys]},
                    f"{len(deploys)} deploy(s) in last {args.since_minutes}m: "
                    + ", ".join(f"{d.service}@{d.version} ({d.ts:%H:%M})" for d in deploys))
        if isinstance(args, TopologyIn):
            info = env.topology.get(args.service)
            if info is None:
                names = sorted(s.name for s in env.topology.services())
                return {"error": f"unknown service {args.service}", "services": names}, "unknown service"
            neighbours = sorted(s.name for s in env.topology.services()
                                if s.node_pool == info.node_pool and s.name != info.name and s.tier == "app")
            return ({**info.model_dump(), "node_pool_neighbours": neighbours},
                    f"topology {info.name}: deps={info.depends_on} dependents={info.dependents}")
        if isinstance(args, RunbooksIn):
            hits = self.runbooks.search(args.query, 3)
            return ({"hits": [h.model_dump() for h in hits]},
                    "runbooks: " + ", ".join(f"{h.runbook}#{h.section}" for h in hits))
        raise ValueError(f"not a read tool: {name}")
