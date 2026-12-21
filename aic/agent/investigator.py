"""The investigation loop: model turn -> tool calls -> results, under hard budgets.

Budgets (steps, tool calls, estimated cost) are enforced here, outside the model. Read-only
tools run directly; remediation tools only *propose* through ``ApprovalService``; control tools
record hypotheses or finish. Every turn, tool call and decision is written to the audit log.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from typing import Any

import structlog
from pydantic import ValidationError

from aic.accounting import Pricing
from aic.agent.tools import (
    CONTROL_TOOLS,
    INPUT_MODELS,
    READ_TOOLS,
    REMEDIATION_TOOLS,
    RollbackIn,
    ScaleIn,
    ToolBox,
    build_tool_specs,
)
from aic.domain import (
    ActionStatus,
    Findings,
    Hypothesis,
    Incident,
    IncidentStatus,
    NextStep,
    RemediationAction,
    TimelineEntry,
    ToolCall,
    ToolResult,
)
from aic.events import EventPublisher
from aic.llm.errors import ModelError
from aic.observability import AGENT_STEPS, INVESTIGATIONS, LLM_COST, TOOL_CALLS
from aic.ports import Environment, IncidentBrief, IncidentStore, ReasoningModel, RunbookStore
from aic.safety.approvals import ApprovalService

log = structlog.get_logger(__name__)


@dataclass(frozen=True)
class Budgets:
    max_steps: int = 12
    max_tool_calls: int = 40
    max_cost_usd: float = 2.0


def validate_hypotheses(raw: list[dict[str, Any]], known: set[str]) -> tuple[list[Hypothesis], list[str]]:
    """Parse hypotheses and enforce evidence links.

    Unknown evidence ids are stripped and reported. A hypothesis left with no valid evidence is
    kept (so the human sees it) but demoted below every supported one and capped at 0.1 confidence.
    """
    unknown: list[str] = []
    supported: list[Hypothesis] = []
    unsupported: list[Hypothesis] = []
    for item in raw:
        h = Hypothesis.model_validate({**item, "confidence": min(max(float(item.get("confidence", 0)), 0), 1)})
        bad = [e for e in h.evidence_ids if e not in known]
        unknown.extend(b for b in bad if b not in unknown)
        h.evidence_ids = [e for e in h.evidence_ids if e in known]
        if h.evidence_ids:
            supported.append(h)
        else:
            h.confidence = min(h.confidence, 0.1)
            h.statement = "[UNSUPPORTED - no valid evidence] " + h.statement
            unsupported.append(h)
    ordered = sorted(supported, key=lambda h: h.rank) + sorted(unsupported, key=lambda h: h.rank)
    for i, h in enumerate(ordered, start=1):
        h.rank = i
    return ordered, unknown


class Investigator:
    def __init__(self, model: ReasoningModel, runbooks: RunbookStore, approvals: ApprovalService,
                 store: IncidentStore, events: EventPublisher, pricing: Pricing, budgets: Budgets) -> None:
        self.model = model
        self.runbooks = runbooks
        self.approvals = approvals
        self.store = store
        self.events = events
        self.pricing = pricing
        self.budgets = budgets
        self.specs = build_tool_specs()

    # ------------------------------------------------------------ helpers
    def _emit(self, inc: Incident, step: int, kind: str, data: dict[str, Any]) -> None:
        self.events.emit(inc.id, step, kind, data)

    def _audit(self, inc: Incident, kind: str, actor: str, data: dict[str, Any]) -> None:
        self.store.append_audit(inc.id, kind, actor, data)

    def _set_status(self, inc: Incident, status: IncidentStatus, step: int) -> None:
        inc.status = status
        self.store.save_incident(inc)
        self._emit(inc, step, "status", {"status": status.value})

    # ------------------------------------------------------------ main loop
    def run(self, inc: Incident, env: Environment) -> Incident:
        started = time.perf_counter()
        box = ToolBox(env, self.runbooks)
        self._set_status(inc, IncidentStatus.INVESTIGATING, 0)
        self._audit(inc, "investigation_started", "system", {
            "model": self.model.name, "budgets": self.budgets.__dict__, "alerts": len(inc.alerts)})
        brief = IncidentBrief(incident_id=inc.id, env=inc.env, service=inc.service, title=inc.title,
                              alerts=inc.alerts, now=env.now)
        try:
            session = self.model.start(brief, self.specs)
            findings = self._loop(inc, env, box, session)
        except ModelError as exc:
            log.warning("investigation_failed", incident=inc.id, error=str(exc))
            inc.error = f"{type(exc).__name__}: {exc}"
            inc.evidence = box.evidence
            self._audit(inc, "investigation_failed", "system", {"error": inc.error})
            self._emit(inc, inc.usage.steps, "error", {"error": inc.error})
            self._set_status(inc, IncidentStatus.FAILED, inc.usage.steps)
            INVESTIGATIONS.labels("failed").inc()
            return inc

        inc.evidence = box.evidence
        if findings is not None:
            inc.findings = findings
            self._emit(inc, inc.usage.steps, "findings", findings.model_dump(mode="json"))
        pending = any(a.status == ActionStatus.PENDING for a in self.store.list_actions(inc.id))
        if inc.status != IncidentStatus.BUDGET_EXHAUSTED:
            inc.status = IncidentStatus.AWAITING_APPROVAL if pending else IncidentStatus.INVESTIGATED
        self._audit(inc, "investigation_finished", "system", {
            "status": inc.status.value, "usage": inc.usage.model_dump(),
            "seconds": round(time.perf_counter() - started, 3)})
        self._set_status(inc, inc.status, inc.usage.steps)
        INVESTIGATIONS.labels(inc.status.value).inc()
        AGENT_STEPS.observe(inc.usage.steps)
        return inc

    def _exhausted(self, inc: Incident) -> str | None:
        b, u = self.budgets, inc.usage
        if u.steps >= b.max_steps:
            return f"step budget ({b.max_steps}) exhausted"
        if u.cost_usd >= b.max_cost_usd:
            return f"cost budget (${b.max_cost_usd:.2f}) exhausted"
        return None

    def _loop(self, inc: Incident, env: Environment, box: ToolBox, session: Any) -> Findings | None:
        nudged = False
        warned = False
        while True:
            reason = self._exhausted(inc)
            if reason:
                return self._budget_stop(inc, reason)
            if not warned and (inc.usage.steps >= self.budgets.max_steps - 2
                               or inc.usage.tool_calls >= self.budgets.max_tool_calls - 3):
                warned = True
                session.add_note("Budget nearly exhausted: record hypotheses and call submit_findings now.")

            turn = session.next_turn()
            inc.usage.steps += 1
            step = inc.usage.steps
            inc.usage.tokens = inc.usage.tokens + turn.usage
            turn_cost = self.pricing.cost(turn.usage)
            inc.usage.cost_usd = round(inc.usage.cost_usd + turn_cost, 6)
            LLM_COST.inc(turn_cost)
            self._audit(inc, "model_turn", self.model.name, {
                "step": step, "usage": turn.usage.model_dump(), "text": turn.text[:2000],
                "tool_calls": [c.model_dump() for c in turn.tool_calls]})
            self._emit(inc, step, "model", {"text": turn.text[:2000], "tool_calls": len(turn.tool_calls),
                                            "cost_usd": inc.usage.cost_usd})
            self.store.save_incident(inc)
            if turn.paused:
                continue
            if not turn.tool_calls:
                if nudged:
                    return self._fallback_findings(inc, "model stopped without calling submit_findings")
                nudged = True
                session.add_note("You must finish by calling submit_findings.")
                continue

            results: list[ToolResult] = []
            findings: Findings | None = None
            for call in turn.tool_calls:
                result, maybe = self._run_call(inc, env, box, call, step)
                results.append(result)
                if maybe is not None:
                    findings = maybe
            session.add_tool_results(results)
            if findings is not None:
                return findings

    def _run_call(self, inc: Incident, env: Environment, box: ToolBox, call: ToolCall,
                  step: int) -> tuple[ToolResult, Findings | None]:
        def err(msg: str, status: str = "error") -> tuple[ToolResult, None]:
            TOOL_CALLS.labels(call.name, status).inc()
            self._audit(inc, "tool_error", "agent", {"step": step, "tool": call.name, "error": msg})
            self._emit(inc, step, "tool_result", {"tool": call.name, "error": msg})
            return ToolResult(call_id=call.id, content=json.dumps({"error": msg}), is_error=True), None

        self._emit(inc, step, "tool_call", {"tool": call.name, "input": call.input})
        if call.name not in CONTROL_TOOLS:
            if inc.usage.tool_calls >= self.budgets.max_tool_calls:
                return err(f"tool-call budget ({self.budgets.max_tool_calls}) exhausted; call submit_findings",
                           "budget")
            inc.usage.tool_calls += 1

        if call.name in READ_TOOLS:
            try:
                content = box.run_read(call.name, call.input, step)
            except ValidationError as exc:
                return err(f"invalid input: {exc.errors(include_url=False)}")
            ev = box.evidence[-1]
            TOOL_CALLS.labels(call.name, "ok").inc()
            self._audit(inc, "tool_call", "agent", {"step": step, "tool": call.name, "input": call.input,
                                                     "evidence_id": ev.id, "summary": ev.summary})
            self._emit(inc, step, "tool_result", {"tool": call.name, "evidence_id": ev.id,
                                                  "summary": ev.summary})
            return ToolResult(call_id=call.id, content=content), None

        if call.name in REMEDIATION_TOOLS:
            try:
                args = INPUT_MODELS[call.name].model_validate(call.input)
            except ValidationError as exc:
                return err(f"invalid input: {exc.errors(include_url=False)}")
            action = RemediationAction(
                kind=call.name,  # type: ignore[arg-type]
                service=args.service,  # type: ignore[attr-defined]
                env=inc.env,
                replicas=args.replicas if isinstance(args, ScaleIn) else None,
                target_version=(args.target_version or None) if isinstance(args, RollbackIn) else None,
            )
            req = self.approvals.propose(inc, action, args.rationale,  # type: ignore[attr-defined]
                                         args.evidence_ids, env.topology, step)  # type: ignore[attr-defined]
            TOOL_CALLS.labels(call.name, req.status.value).inc()
            body = {"action_id": req.id, "status": "pending_approval" if req.status == ActionStatus.PENDING
                    else "blocked", "reasons": req.decision.reasons,
                    "blast_radius": req.decision.blast_radius.model_dump() if req.decision.blast_radius else None,
                    "executed": False,
                    "note": "Nothing has been executed. A human must approve this request."
                    if req.status == ActionStatus.PENDING else "Blocked by policy; it cannot be approved."}
            return ToolResult(call_id=call.id, content=json.dumps(body)), None

        if call.name == "update_hypotheses":
            try:
                hyps, unknown = validate_hypotheses(call.input.get("hypotheses", []), box.known_evidence())
            except (ValidationError, TypeError, ValueError) as exc:
                return err(f"invalid hypotheses: {exc}")
            inc.hypothesis_history.append((step, hyps))
            TOOL_CALLS.labels(call.name, "ok").inc()
            self._audit(inc, "hypotheses", "agent", {"step": step, "hypotheses": [h.model_dump() for h in hyps],
                                                     "unknown_evidence": unknown})
            self._emit(inc, step, "hypotheses", {"hypotheses": [h.model_dump() for h in hyps],
                                                 "unknown_evidence": unknown})
            msg: dict[str, Any] = {"recorded": len(hyps)}
            if unknown:
                msg["warning"] = f"unknown evidence ids removed: {unknown}"
            return ToolResult(call_id=call.id, content=json.dumps(msg)), None

        if call.name == "submit_findings":
            try:
                hyps, unknown = validate_hypotheses(call.input.get("hypotheses", []), box.known_evidence())
                known = box.known_evidence()
                timeline = [TimelineEntry.model_validate(t) for t in call.input.get("timeline", [])]
                for t in timeline:
                    t.evidence_ids = [e for e in t.evidence_ids if e in known]
                findings = Findings(summary=str(call.input.get("summary", "")), timeline=timeline,
                                    hypotheses=hyps,
                                    next_step=NextStep.model_validate(call.input.get("next_step", {})),
                                    unsupported_evidence_ids=unknown)
            except (ValidationError, TypeError, ValueError) as exc:
                return err(f"invalid findings: {exc}")
            if hyps:
                inc.hypothesis_history.append((step, hyps))
            TOOL_CALLS.labels(call.name, "ok").inc()
            self._audit(inc, "findings_submitted", "agent", {"step": step, "findings": findings.model_dump()})
            return ToolResult(call_id=call.id, content=json.dumps({"accepted": True})), findings

        return err(f"unknown tool {call.name}")

    def _fallback_findings(self, inc: Incident, why: str) -> Findings:
        hyps = inc.hypothesis_history[-1][1] if inc.hypothesis_history else []
        self._audit(inc, "findings_fallback", "system", {"reason": why})
        return Findings(summary=f"Investigation ended early ({why}); showing the last recorded hypotheses.",
                        timeline=[], hypotheses=hyps,
                        next_step=NextStep(kind="escalate", description=f"Human review needed: {why}."))

    def _budget_stop(self, inc: Incident, reason: str) -> Findings:
        self._emit(inc, inc.usage.steps, "budget", {"reason": reason})
        self._audit(inc, "budget_exhausted", "system", {"reason": reason, "usage": inc.usage.model_dump()})
        inc.status = IncidentStatus.BUDGET_EXHAUSTED
        return self._fallback_findings(inc, reason)
