"""Typed configuration loaded from ``AIC_``-prefixed environment variables (12-factor)."""

from __future__ import annotations

from typing import Literal

from pydantic_settings import BaseSettings, SettingsConfigDict

Effort = Literal["low", "medium", "high", "xhigh", "max"]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_prefix="AIC_", extra="ignore")

    env: Literal["dev", "test", "prod"] = "dev"
    service_name: str = "aiops-incident-copilot"

    # --- Reasoning model. "fake" = deterministic scripted investigator (CI, offline demos).
    llm_provider: Literal["claude", "fake"] = "fake"
    claude_model: str = "claude-opus-5-5"
    claude_effort: Effort = "high"
    claude_max_tokens: int = 16000  # non-streaming requests: keep under the SDK long-request limit
    claude_fallbacks: bool = True  # server-side fallback beta

    # --- Investigation budgets (enforced by the loop, not by the model)
    max_steps: int = 12  # model turns
    max_tool_calls: int = 40
    max_cost_usd: float = 2.00

    # --- Pricing used for the cost budget and cost metrics. List prices for claude-opus-5-5 at the
    # time of writing - verify against the current price list before relying on them.
    price_input_per_mtok: float = 4.00
    price_output_per_mtok: float = 20.00
    price_cache_write_per_mtok: float = 5.00
    price_cache_read_per_mtok: float = 0.20

    # --- Safety
    dry_run: bool = True  # executor never touches a cluster unless this is false AND a real executor exists
    policy_path: str = "policies/default.yaml"
    approval_ttl_minutes: int = 30
    slack_signing_secret: str = ""  # verifies /slack/interactions when set
    api_token: str = ""  # bearer token for mutating endpoints when set

    # --- Data
    scenarios_dir: str = "scenarios"
    runbooks_dir: str = "runbooks"
    default_scenario: str = "bad-deploy-5xx"  # used when an alert has no aic_scenario label
    database_path: str = "aic.db"  # SQLite; ":memory:" for tests
