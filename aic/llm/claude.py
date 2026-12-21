"""Claude adapter for the ``ReasoningModel`` port (official ``anthropic`` SDK).

Conventions on every request:

* ``client.beta.messages.create`` with ``betas=["server-side-fallback-2026-07-01"]`` and
  ``fallbacks="default"``.
* ``model="claude-opus-5-5"``, ``thinking={"type": "adaptive"}``, explicit
  ``output_config={"effort": ...}``. No ``budget_tokens``, no sampling parameters, no assistant
  prefill; ``tool_choice`` is ``auto`` and every tool is ``strict: true``.
* The static system prompt carries ``cache_control``; the last tool definition does too, so the
  tools + system prefix is read from the prompt cache on later turns.
* ``stop_reason`` is checked before content is used: ``refusal`` -> ``ModelRefusal``,
  ``max_tokens`` / ``model_context_window_exceeded`` -> ``ModelTruncated`` (tool calls from a
  truncated turn are never executed), ``pause_turn`` -> the turn is resumed.
* Manual tool loop: assistant content (thinking blocks included) is appended back unchanged; all
  tool results of one turn go back in a single user message.

This adapter has unit tests against a stubbed client only; it has not been run against the live API
in this repository.
"""

from __future__ import annotations

from typing import Any

from aic.domain import ModelTurn, TokenUsage, ToolCall, ToolResult, ToolSpec
from aic.llm import prompts
from aic.llm.errors import ModelRefusal, ModelTruncated
from aic.ports import IncidentBrief

FALLBACK_BETA = "server-side-fallback-2026-07-01"
_TRUNCATED = ("max_tokens", "model_context_window_exceeded")


def usage_from_api(u: Any) -> TokenUsage:
    return TokenUsage(
        input_tokens=getattr(u, "input_tokens", 0) or 0,
        output_tokens=getattr(u, "output_tokens", 0) or 0,
        cache_creation_input_tokens=getattr(u, "cache_creation_input_tokens", 0) or 0,
        cache_read_input_tokens=getattr(u, "cache_read_input_tokens", 0) or 0,
    )


class ClaudeReasoningModel:
    def __init__(self, model: str, effort: str, max_tokens: int, fallbacks: bool = True,
                 client: Any = None) -> None:
        if client is None:
            from anthropic import Anthropic

            client = Anthropic()  # zero-arg: reads the API key / profile from the environment
        self._client = client
        self.name = model
        self.effort = effort
        self.max_tokens = max_tokens
        self.fallbacks = fallbacks

    def request_kwargs(self) -> dict[str, Any]:
        kw: dict[str, Any] = {
            "model": self.name,
            "max_tokens": self.max_tokens,
            "thinking": {"type": "adaptive"},
            "output_config": {"effort": self.effort},
            "system": [{"type": "text", "text": prompts.SYSTEM, "cache_control": {"type": "ephemeral"}}],
        }
        if self.fallbacks:
            kw["betas"] = [FALLBACK_BETA]
            kw["fallbacks"] = "default"
        return kw

    def start(self, brief: IncidentBrief, tools: list[ToolSpec]) -> ClaudeSession:
        return ClaudeSession(self, brief, tools)


class ClaudeSession:
    def __init__(self, model: ClaudeReasoningModel, brief: IncidentBrief, tools: list[ToolSpec]) -> None:
        self._m = model
        self.messages: list[dict[str, Any]] = [{"role": "user", "content": prompts.render_brief(brief)}]
        self.tools: list[dict[str, Any]] = [
            {"name": t.name, "description": t.description, "input_schema": t.input_schema, "strict": True}
            for t in tools
        ]
        if self.tools:
            self.tools[-1]["cache_control"] = {"type": "ephemeral"}
        self._pending_notes: list[str] = []

    def next_turn(self) -> ModelTurn:
        if self._pending_notes:
            self._append_user_blocks([{"type": "text", "text": n} for n in self._pending_notes])
            self._pending_notes.clear()
        resp = self._m._client.beta.messages.create(
            **self._m.request_kwargs(), tools=self.tools, tool_choice={"type": "auto"}, messages=self.messages,
        )
        usage = usage_from_api(resp.usage)
        if resp.stop_reason == "refusal":
            details = getattr(resp, "stop_details", None)
            raise ModelRefusal(getattr(details, "category", None) if details else None)
        if resp.stop_reason in _TRUNCATED:
            raise ModelTruncated(f"output truncated (stop_reason={resp.stop_reason})")

        # Pass the assistant content back unchanged - thinking blocks included.
        self.messages.append({"role": "assistant", "content": resp.content})
        text = "".join(b.text for b in resp.content if getattr(b, "type", None) == "text")
        if resp.stop_reason == "pause_turn":
            return ModelTurn(text=text, usage=usage, paused=True)
        calls = [ToolCall(id=b.id, name=b.name, input=dict(b.input))
                 for b in resp.content if getattr(b, "type", None) == "tool_use"]
        return ModelTurn(text=text, usage=usage, tool_calls=calls if resp.stop_reason == "tool_use" else [])

    def _append_user_blocks(self, blocks: list[dict[str, Any]]) -> None:
        last = self.messages[-1]
        if last["role"] == "user" and isinstance(last["content"], list):
            last["content"].extend(blocks)
        elif last["role"] == "user":
            last["content"] = [{"type": "text", "text": last["content"]}, *blocks]
        else:
            self.messages.append({"role": "user", "content": blocks})

    def add_tool_results(self, results: list[ToolResult]) -> None:
        self.messages.append({"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": r.call_id, "content": r.content, "is_error": r.is_error}
            for r in results
        ]})

    def add_note(self, text: str) -> None:
        self._pending_notes.append(text)
