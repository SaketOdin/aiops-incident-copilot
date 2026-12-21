"""Structured logging and Prometheus metrics."""

from __future__ import annotations

import logging
from typing import Any

import structlog
from prometheus_client import Counter, Histogram

HTTP_REQUESTS = Counter("aic_http_requests_total", "HTTP requests", ["route", "method", "status"])
HTTP_LATENCY = Histogram("aic_http_request_seconds", "HTTP request latency", ["route"])
ALERTS_RECEIVED = Counter("aic_alerts_received_total", "Alerts received via webhook", ["status"])
INVESTIGATIONS = Counter("aic_investigations_total", "Investigations by final status", ["status"])
AGENT_STEPS = Histogram("aic_agent_steps", "Model turns per investigation", buckets=(1, 2, 4, 6, 8, 10, 12, 16))
TOOL_CALLS = Counter("aic_tool_calls_total", "Agent tool calls", ["tool", "status"])
LLM_COST = Counter("aic_llm_cost_usd_total", "Estimated LLM spend in USD")
APPROVAL_DECISIONS = Counter("aic_approval_decisions_total", "Human approval decisions", ["decision"])


def configure_logging(env: str) -> None:
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    renderer: Any = (structlog.processors.JSONRenderer() if env == "prod"
                     else structlog.dev.ConsoleRenderer(colors=False))
    structlog.configure(processors=[
        structlog.contextvars.merge_contextvars,
        structlog.processors.add_log_level,
        structlog.processors.TimeStamper(fmt="iso"),
        renderer,
    ])
