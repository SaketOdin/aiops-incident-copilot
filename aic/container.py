"""Composition root: the only place that knows which adapter implements which port."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from aic.accounting import Pricing
from aic.adapters.executor import DryRunExecutor
from aic.adapters.replay import ScenarioEnvironmentFactory
from aic.adapters.runbooks import MarkdownRunbookStore
from aic.adapters.sqlite_store import SqliteIncidentStore
from aic.agent.investigator import Budgets, Investigator
from aic.config import Settings
from aic.events import EventPublisher
from aic.llm.claude import ClaudeReasoningModel
from aic.llm.fake import ScriptedInvestigator
from aic.ports import Executor, ReasoningModel
from aic.safety.approvals import ApprovalService
from aic.safety.policy import PolicyDocument, PolicyEngine
from aic.scenarios.model import ScenarioLibrary
from aic.service import IncidentService

ROOT = Path(__file__).resolve().parents[1]


def resolve(p: str) -> Path:
    path = Path(p)
    return path if path.is_absolute() or path.exists() else ROOT / path


@dataclass
class Container:
    settings: Settings
    store: SqliteIncidentStore
    library: ScenarioLibrary
    envs: ScenarioEnvironmentFactory
    policy: PolicyEngine
    executor: Executor
    approvals: ApprovalService
    model: ReasoningModel
    investigator: Investigator
    incidents: IncidentService
    events: EventPublisher

    def close(self) -> None:
        self.store.close()


def build_container(settings: Settings, *, model: ReasoningModel | None = None,
                    executor: Executor | None = None) -> Container:
    store = SqliteIncidentStore(settings.database_path)
    library = ScenarioLibrary(resolve(settings.scenarios_dir))
    envs = ScenarioEnvironmentFactory(library, settings.default_scenario)
    runbooks = MarkdownRunbookStore(resolve(settings.runbooks_dir))
    policy = PolicyEngine(PolicyDocument.load(resolve(settings.policy_path)))
    events = EventPublisher(store)
    executor = executor or DryRunExecutor()
    approvals = ApprovalService(store, policy, executor, envs, events, settings.dry_run,
                                settings.approval_ttl_minutes)
    if model is None:
        model = (ClaudeReasoningModel(settings.claude_model, settings.claude_effort, settings.claude_max_tokens,
                                      fallbacks=settings.claude_fallbacks)
                 if settings.llm_provider == "claude" else ScriptedInvestigator())
    pricing = Pricing(settings.price_input_per_mtok, settings.price_output_per_mtok,
                      settings.price_cache_write_per_mtok, settings.price_cache_read_per_mtok)
    budgets = Budgets(settings.max_steps, settings.max_tool_calls, settings.max_cost_usd)
    investigator = Investigator(model, runbooks, approvals, store, events, pricing, budgets)
    incidents = IncidentService(store, envs, investigator)
    return Container(settings=settings, store=store, library=library, envs=envs, policy=policy,
                     executor=executor, approvals=approvals, model=model, investigator=investigator,
                     incidents=incidents, events=events)
