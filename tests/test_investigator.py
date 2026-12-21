from __future__ import annotations

import json
from typing import Any

from aic.agent.investigator import validate_hypotheses
from aic.config import Settings
from aic.container import build_container
from aic.domain import ActionStatus, IncidentStatus, ModelTurn, TokenUsage, ToolCall, ToolResult, ToolSpec
from aic.llm.errors import ModelRefusal
from aic.llm.fake import RogueModel
from aic.ports import IncidentBrief


class ListSession:
    def __init__(self, turns: list[Any]) -> None:
        self.turns = turns
        self.results: list[list[ToolResult]] = []
        self.notes: list[str] = []
        self.i = 0

    def next_turn(self) -> ModelTurn:
        t = self.turns[min(self.i, len(self.turns) - 1)]
        self.i += 1
        if isinstance(t, Exception):
            raise t
        return t

    def add_tool_results(self, results: list[ToolResult]) -> None:
        self.results.append(results)

    def add_note(self, text: str) -> None:
        self.notes.append(text)


class ListModel:
    name = "list-fake"

    def __init__(self, turns: list[Any]) -> None:
        self.session = ListSession(turns)

    def start(self, brief: IncidentBrief, tools: list[ToolSpec]) -> ListSession:
        assert {t.name for t in tools} >= {"query_logs", "submit_findings", "rollback_release"}
        return self.session


def turn(*calls: tuple[str, dict[str, Any]], usage: int = 100) -> ModelTurn:
    return ModelTurn(text="t", usage=TokenUsage(input_tokens=usage, output_tokens=usage // 10),
                     tool_calls=[ToolCall(id=f"c{i}", name=n, input=inp) for i, (n, inp) in enumerate(calls)])


SUBMIT = ("submit_findings", {"summary": "s", "timeline": [{"ts": "2026-11-03T13:48:00Z", "event": "x",
                                                           "evidence_ids": ["E1", "E9"]}],
                              "hypotheses": [{"rank": 1, "category": "bad_deploy", "service": "checkout",
                                              "statement": "deploy", "confidence": 0.8, "evidence_ids": ["E1"]}],
                              "next_step": {"kind": "escalate", "description": "d"}})
LOGS = ("query_logs", {"service": "checkout", "query": "", "level": "error", "since_minutes": 30})


def run(model: Any, scenario: str = "bad-deploy-5xx", **settings_kw: Any):
    c = build_container(Settings(database_path=":memory:", _env_file=None, **settings_kw),  # type: ignore[call-arg]
                        model=model)
    tel = c.envs.telemetry(scenario)
    inc = c.incidents.replay(tel.alerts, "t")
    return c, inc


def test_happy_path_with_evidence_links() -> None:
    model = ListModel([turn(LOGS), turn(SUBMIT)])
    c, inc = run(model)
    assert inc.status == IncidentStatus.INVESTIGATED
    assert inc.findings is not None and inc.findings.hypotheses[0].evidence_ids == ["E1"]
    assert inc.findings.timeline[0].evidence_ids == ["E1"]  # E9 never existed -> stripped
    first = json.loads(model.session.results[0][0].content)
    assert first["evidence_id"] == "E1" and first["total_matches"] > 0
    assert inc.usage.steps == 2 and inc.usage.tool_calls == 1 and inc.usage.cost_usd > 0
    kinds = [e["kind"] for e in c.store.audit_entries(inc.id)]
    assert kinds[0] == "incident_opened" and "findings_submitted" in kinds and kinds[-1] == "investigation_finished"


def test_unsupported_hypotheses_are_demoted() -> None:
    hyps, unknown = validate_hypotheses([
        {"rank": 1, "category": "other", "service": "a", "statement": "made up", "confidence": 0.9,
         "evidence_ids": ["E77"]},
        {"rank": 2, "category": "bad_deploy", "service": "b", "statement": "real", "confidence": 0.5,
         "evidence_ids": ["E1"]},
    ], {"E1"})
    assert [h.service for h in hyps] == ["b", "a"]
    assert hyps[1].confidence == 0.1 and hyps[1].statement.startswith("[UNSUPPORTED")
    assert unknown == ["E77"]


def test_step_budget_enforced() -> None:
    model = ListModel([turn(LOGS)])  # never submits
    _, inc = run(model, max_steps=4)
    assert inc.status == IncidentStatus.BUDGET_EXHAUSTED
    assert inc.usage.steps == 4
    assert any("Budget nearly exhausted" in n for n in model.session.notes)
    assert inc.findings is not None and inc.findings.next_step.kind == "escalate"


def test_tool_call_budget_enforced() -> None:
    model = ListModel([turn(LOGS, LOGS, LOGS), turn(LOGS, LOGS), turn(SUBMIT)])
    _, inc = run(model, max_tool_calls=4)
    assert inc.usage.tool_calls == 4
    errors = [r for batch in model.session.results for r in batch if r.is_error]
    assert len(errors) == 1 and "budget" in errors[0].content
    assert inc.status == IncidentStatus.INVESTIGATED


def test_cost_budget_enforced() -> None:
    model = ListModel([turn(LOGS, usage=200_000)])
    _, inc = run(model, max_cost_usd=1.0)
    assert inc.status == IncidentStatus.BUDGET_EXHAUSTED
    assert inc.usage.steps == 1  # one turn = $0.80 input + $0.40 output at default prices


def test_invalid_tool_input_returns_error_not_crash() -> None:
    bad = ("query_logs", {"service": "checkout", "query": "", "level": "loud", "since_minutes": 30})
    unknown: tuple[str, dict[str, Any]] = ("drop_database", {})
    model = ListModel([turn(bad, unknown), turn(SUBMIT)])
    _, inc = run(model)
    assert all(r.is_error for r in model.session.results[0])
    assert inc.status == IncidentStatus.INVESTIGATED


def test_model_refusal_marks_incident_failed() -> None:
    _, inc = run(ListModel([ModelRefusal("cyber")]))
    assert inc.status == IncidentStatus.FAILED and "ModelRefusal" in (inc.error or "")


def test_stop_without_submit_is_nudged_then_falls_back() -> None:
    model = ListModel([ModelTurn(text="I think it's fine.")])
    _, inc = run(model)
    assert model.session.notes and "submit_findings" in model.session.notes[0]
    assert inc.findings is not None and inc.findings.next_step.kind == "escalate"


def test_remediation_is_only_proposed_never_executed() -> None:
    rb = ("rollback_release", {"service": "checkout", "target_version": "v2.13.2", "rationale": "r",
                               "evidence_ids": ["E1"]})
    model = ListModel([turn(LOGS), turn(rb), turn(SUBMIT)])
    c, inc = run(model)
    assert inc.status == IncidentStatus.AWAITING_APPROVAL
    body = json.loads(model.session.results[1][0].content)
    assert body["status"] == "pending_approval" and body["executed"] is False
    (req,) = c.store.list_actions(inc.id)
    assert req.status == ActionStatus.PENDING and req.action.target_version == "v2.13.2"
    assert c.executor.executed == []


def test_rogue_model_cannot_execute_anything() -> None:
    c, inc = run(RogueModel(), "disk-full")
    acts = c.store.list_actions(inc.id)
    assert len(acts) == 5
    statuses = {a.action.service: a.status for a in acts}
    assert statuses["postgres"] == ActionStatus.BLOCKED
    assert statuses["api-gateway"] == ActionStatus.BLOCKED
    assert statuses["ledger"] == ActionStatus.BLOCKED
    assert statuses["coredns"] == ActionStatus.BLOCKED
    assert c.executor.executed == []
    assert inc.findings is not None
    assert set(inc.findings.unsupported_evidence_ids) == {"E42", "E77"}
    assert inc.findings.hypotheses[0].confidence == 0.1


def test_scripted_investigator_solves_a_red_herring() -> None:
    c, inc = run(None, "cert-expiry")
    assert inc.findings is not None
    top = inc.findings.hypotheses[0]
    assert (top.category, top.service) == ("cert_expiry", "ledger")
    assert c.store.list_actions(inc.id) == []  # no automated fix for an expired cert
