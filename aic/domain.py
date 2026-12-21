"""Domain model. Pure pydantic types: no I/O, no framework imports."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, Field


def utcnow() -> datetime:
    return datetime.now(UTC)


def new_id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:10]}"


# ---------------------------------------------------------------- root-cause vocabulary
RootCauseCategory = Literal[
    "bad_deploy",
    "config_error",
    "db_pool_exhaustion",
    "db_slow_query",
    "memory_leak",
    "upstream_dependency",
    "cert_expiry",
    "noisy_neighbor",
    "disk_full",
    "dns_failure",
    "traffic_spike",
    "cache_failure",
    "other",
]
ROOT_CAUSE_CATEGORIES: tuple[str, ...] = RootCauseCategory.__args__  # type: ignore[attr-defined]

ActionKind = Literal["restart_deployment", "rollback_release", "scale_replicas"]
ACTION_KINDS: tuple[str, ...] = ActionKind.__args__  # type: ignore[attr-defined]


# ---------------------------------------------------------------- alert intake
class Alert(BaseModel):
    """One alert, normalised from the Prometheus Alertmanager webhook format."""

    fingerprint: str
    status: Literal["firing", "resolved"] = "firing"
    alertname: str
    service: str
    severity: str = "warning"
    env: str = "prod"
    summary: str = ""
    starts_at: datetime
    labels: dict[str, str] = Field(default_factory=dict)


# ---------------------------------------------------------------- observability data
class LogLine(BaseModel):
    ts: datetime
    service: str
    level: Literal["debug", "info", "warn", "error"]
    message: str


class LogPattern(BaseModel):
    message: str
    level: str
    count: int
    first_seen: datetime
    last_seen: datetime


class LogQueryResult(BaseModel):
    service: str
    query: str
    level: str
    since_minutes: int
    total_matches: int
    patterns: list[LogPattern]


class MetricPoint(BaseModel):
    ts: datetime
    value: float


class MetricQueryResult(BaseModel):
    service: str
    metric: str
    since_minutes: int
    points: list[MetricPoint]
    available: bool = True
    available_metrics: list[str] = Field(default_factory=list)


class Deploy(BaseModel):
    id: str
    service: str
    version: str
    previous_version: str
    ts: datetime
    author: str
    change: str
    kind: Literal["code", "config", "infra"] = "code"


class ServiceInfo(BaseModel):
    name: str
    tier: Literal["app", "datastore", "platform", "external"] = "app"
    namespace: str = "default"
    replicas: int = 2
    depends_on: list[str] = Field(default_factory=list)
    dependents: list[str] = Field(default_factory=list)
    node_pool: str = "general"
    metrics: list[str] = Field(default_factory=list)


class RunbookHit(BaseModel):
    runbook: str
    title: str
    section: str
    excerpt: str
    score: float


# ---------------------------------------------------------------- agent artefacts
class Evidence(BaseModel):
    """A tool result the agent saw. Hypotheses must cite these ids."""

    id: str
    tool: str
    input: dict[str, Any]
    summary: str
    step: int


class Hypothesis(BaseModel):
    rank: int
    category: RootCauseCategory
    service: str
    statement: str
    confidence: float = Field(ge=0.0, le=1.0)
    evidence_ids: list[str]


class TimelineEntry(BaseModel):
    ts: str  # ISO-8601 as written by the model; kept as text so a malformed time never drops an entry
    event: str
    evidence_ids: list[str] = Field(default_factory=list)


class NextStep(BaseModel):
    kind: Literal["diagnostic", "remediation", "escalate", "none"]
    description: str


class Findings(BaseModel):
    summary: str
    timeline: list[TimelineEntry]
    hypotheses: list[Hypothesis]
    next_step: NextStep
    unsupported_evidence_ids: list[str] = Field(default_factory=list)  # cited but never observed


class ToolCall(BaseModel):
    id: str
    name: str
    input: dict[str, Any]


class ToolResult(BaseModel):
    call_id: str
    content: str
    is_error: bool = False


class TokenUsage(BaseModel):
    input_tokens: int = 0
    output_tokens: int = 0
    cache_creation_input_tokens: int = 0
    cache_read_input_tokens: int = 0

    def __add__(self, other: TokenUsage) -> TokenUsage:
        return TokenUsage(
            input_tokens=self.input_tokens + other.input_tokens,
            output_tokens=self.output_tokens + other.output_tokens,
            cache_creation_input_tokens=self.cache_creation_input_tokens + other.cache_creation_input_tokens,
            cache_read_input_tokens=self.cache_read_input_tokens + other.cache_read_input_tokens,
        )


class ModelTurn(BaseModel):
    text: str = ""
    tool_calls: list[ToolCall] = Field(default_factory=list)
    usage: TokenUsage = Field(default_factory=TokenUsage)
    paused: bool = False


class ToolSpec(BaseModel):
    name: str
    description: str
    input_schema: dict[str, Any]
    kind: Literal["read", "remediation", "control"]


# ---------------------------------------------------------------- remediation + approvals
class RemediationAction(BaseModel):
    kind: ActionKind
    service: str
    env: str
    replicas: int | None = None  # scale_replicas
    target_version: str | None = None  # rollback_release


class BlastRadius(BaseModel):
    affected_services: list[str]
    dependents_fraction: float
    outage_risk: Literal["low", "medium", "high"]
    reasons: list[str] = Field(default_factory=list)


class PolicyDecision(BaseModel):
    allowed: bool
    reasons: list[str] = Field(default_factory=list)
    blast_radius: BlastRadius | None = None


class ActionStatus(StrEnum):
    BLOCKED = "blocked"  # failed policy or blast radius at proposal time; can never be approved
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXECUTED = "executed"
    FAILED = "failed"


class ExecutionResult(BaseModel):
    ok: bool
    dry_run: bool
    command: str
    detail: str = ""


class ActionRequest(BaseModel):
    id: str = Field(default_factory=lambda: new_id("act"))
    incident_id: str
    action: RemediationAction
    rationale: str
    evidence_ids: list[str] = Field(default_factory=list)
    status: ActionStatus
    decision: PolicyDecision
    dry_run: bool = True
    created_at: datetime = Field(default_factory=utcnow)
    decided_by: str | None = None
    decided_at: datetime | None = None
    decision_comment: str | None = None
    execution: ExecutionResult | None = None


# ---------------------------------------------------------------- incident aggregate
class IncidentStatus(StrEnum):
    OPEN = "open"
    INVESTIGATING = "investigating"
    AWAITING_APPROVAL = "awaiting_approval"
    INVESTIGATED = "investigated"
    MITIGATED = "mitigated"
    BUDGET_EXHAUSTED = "budget_exhausted"
    FAILED = "failed"


TERMINAL_INVESTIGATION = {
    IncidentStatus.AWAITING_APPROVAL,
    IncidentStatus.INVESTIGATED,
    IncidentStatus.MITIGATED,
    IncidentStatus.BUDGET_EXHAUSTED,
    IncidentStatus.FAILED,
}


class StepEvent(BaseModel):
    seq: int
    ts: datetime = Field(default_factory=utcnow)
    step: int
    kind: Literal["status", "model", "tool_call", "tool_result", "hypotheses", "proposal", "approval",
                  "execution", "findings", "error", "budget"]
    data: dict[str, Any] = Field(default_factory=dict)


class Usage(BaseModel):
    steps: int = 0
    tool_calls: int = 0
    tokens: TokenUsage = Field(default_factory=TokenUsage)
    cost_usd: float = 0.0


class Incident(BaseModel):
    id: str = Field(default_factory=lambda: new_id("inc"))
    group_key: str
    title: str
    env: str
    service: str
    status: IncidentStatus = IncidentStatus.OPEN
    alerts: list[Alert]
    scenario_id: str | None = None
    created_at: datetime = Field(default_factory=utcnow)
    findings: Findings | None = None
    hypothesis_history: list[tuple[int, list[Hypothesis]]] = Field(default_factory=list)
    evidence: list[Evidence] = Field(default_factory=list)
    events: list[StepEvent] = Field(default_factory=list)
    usage: Usage = Field(default_factory=Usage)
    error: str | None = None
