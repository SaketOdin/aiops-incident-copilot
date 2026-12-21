"""The Claude adapter against a stubbed SDK client (no network)."""

from __future__ import annotations

from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any

import pytest

from aic.agent.tools import build_tool_specs
from aic.domain import Alert, ToolResult
from aic.llm.claude import FALLBACK_BETA, ClaudeReasoningModel
from aic.llm.errors import ModelRefusal, ModelTruncated
from aic.ports import IncidentBrief


def block(**kw: Any) -> SimpleNamespace:
    return SimpleNamespace(**kw)


def resp(stop: str, content: list[Any]) -> SimpleNamespace:
    return SimpleNamespace(stop_reason=stop, content=content, stop_details=None,
                           usage=SimpleNamespace(input_tokens=10, output_tokens=5, cache_creation_input_tokens=3,
                                                 cache_read_input_tokens=7))


class StubMessages:
    def __init__(self, responses: list[Any]) -> None:
        self.responses = responses
        self.calls: list[dict[str, Any]] = []

    def create(self, **kwargs: Any) -> Any:
        snapshot = dict(kwargs)
        snapshot["messages"] = list(kwargs["messages"])
        self.calls.append(snapshot)
        return self.responses.pop(0)


def make(responses: list[Any]) -> tuple[ClaudeReasoningModel, StubMessages]:
    msgs = StubMessages(responses)
    client = SimpleNamespace(beta=SimpleNamespace(messages=msgs))
    return ClaudeReasoningModel("claude-opus-5-5", "high", 16000, client=client), msgs


BRIEF = IncidentBrief(incident_id="inc-1", env="prod", service="checkout", title="t",
                      now=datetime(2026, 1, 1, tzinfo=UTC),
                      alerts=[Alert(fingerprint="f", alertname="HighErrorRate", service="checkout",
                                    starts_at=datetime(2026, 1, 1, tzinfo=UTC))])


def test_request_conventions_and_tool_loop() -> None:
    thinking = block(type="thinking", thinking="hmm", signature="sig")
    tool = block(type="tool_use", id="tu_1", name="query_logs",
                 input={"service": "checkout", "query": "", "level": "error", "since_minutes": 30})
    model, msgs = make([resp("tool_use", [thinking, tool]), resp("end_turn", [block(type="text", text="done")])])
    session = model.start(BRIEF, build_tool_specs())
    t1 = session.next_turn()
    assert [c.name for c in t1.tool_calls] == ["query_logs"]
    assert t1.usage.cache_read_input_tokens == 7
    kw = msgs.calls[0]
    assert kw["model"] == "claude-opus-5-5"
    assert kw["thinking"] == {"type": "adaptive"}
    assert kw["output_config"] == {"effort": "high"}
    assert kw["betas"] == [FALLBACK_BETA] and kw["fallbacks"] == "default"
    assert kw["tool_choice"] == {"type": "auto"}
    assert kw["system"][0]["cache_control"] == {"type": "ephemeral"}
    assert all(t["strict"] is True for t in kw["tools"])
    assert kw["tools"][-1]["cache_control"] == {"type": "ephemeral"}
    for forbidden in ("temperature", "top_p", "top_k", "budget_tokens"):
        assert forbidden not in kw
    for t in kw["tools"]:  # strict schemas: every property required, no extras
        schema = t["input_schema"]
        assert schema["additionalProperties"] is False and set(schema["required"]) == set(schema["properties"])

    session.add_note("budget note")
    session.add_tool_results([ToolResult(call_id="tu_1", content="{}")])
    session.next_turn()
    second = msgs.calls[1]["messages"]
    assert second[1]["role"] == "assistant" and second[1]["content"][0] is thinking  # passed back unchanged
    assert second[2]["role"] == "user"
    assert [b["type"] for b in second[2]["content"]] == ["tool_result", "text"]
    assert second[2]["content"][0]["tool_use_id"] == "tu_1"


def test_refusal_and_truncation_raise_before_content_use() -> None:
    model, _ = make([resp("refusal", [])])
    with pytest.raises(ModelRefusal):
        model.start(BRIEF, build_tool_specs()).next_turn()
    tool = block(type="tool_use", id="tu_1", name="restart_deployment", input={"service": "x"})
    model, _ = make([resp("max_tokens", [tool])])
    with pytest.raises(ModelTruncated):
        model.start(BRIEF, build_tool_specs()).next_turn()


def test_pause_turn_is_resumed() -> None:
    model, msgs = make([resp("pause_turn", [block(type="text", text="...")]),
                        resp("end_turn", [block(type="text", text="ok")])])
    s = model.start(BRIEF, build_tool_specs())
    assert s.next_turn().paused
    s.next_turn()
    assert msgs.calls[1]["messages"][-1]["role"] == "assistant"  # resumed from the paused content


def test_fallbacks_can_be_disabled() -> None:
    msgs = StubMessages([resp("end_turn", [])])
    m = ClaudeReasoningModel("claude-opus-5-5", "low", 1000, fallbacks=False,
                             client=SimpleNamespace(beta=SimpleNamespace(messages=msgs)))
    m.start(BRIEF, []).next_turn()
    assert "betas" not in msgs.calls[0] and "fallbacks" not in msgs.calls[0]
