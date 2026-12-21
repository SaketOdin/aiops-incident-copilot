# Architecture

The design is hexagonal. The core (`aic/agent`, `aic/safety`, `aic/service.py`, `aic/domain.py`)
depends only on the ports in `aic/ports.py`. Adapters plug in at the composition root
(`aic/container.py`).

```mermaid
flowchart LR
  subgraph Inbound
    AM[Alertmanager webhook] --> API
    CLI[aic CLI replay]
    SL[Slack block_actions] --> API
    Human[On-call engineer] -->|approve / reject| API
  end
  API[FastAPI aic/api.py] --> SVC[IncidentService]
  CLI --> SVC
  SVC --> INV[Investigator loop<br/>budgets: steps, tool calls, cost]
  INV <-->|ReasoningModel port| LLM{{Claude adapter<br/>or ScriptedInvestigator / RogueModel}}
  INV -->|read tools| TB[ToolBox<br/>evidence ids E1..En]
  TB --> ENV[(Environment ports<br/>LogStore, MetricStore,<br/>DeployLog, Topology)]
  TB --> RB[(RunbookStore<br/>markdown + BM25)]
  INV -->|remediation tools = propose only| APR[ApprovalService]
  APR --> POL[PolicyEngine<br/>policy file + blast radius]
  API -->|approve| APR
  APR -->|only after approval + policy re-check| EX[Executor<br/>dry-run kubectl]
  INV --> ST[(IncidentStore<br/>SQLite: incidents, events,<br/>actions, hash-chained audit)]
  APR --> ST
  API -->|SSE /events| ST
  API -->|/postmortem| PM[Postmortem generator]
  PM --> ST
  ENV -.replay adapters.-> SC[(Scenario library<br/>YAML -> seeded telemetry)]
```

## Investigation sequence

```mermaid
sequenceDiagram
  participant AM as Alertmanager
  participant API
  participant INV as Investigator
  participant M as Model
  participant T as Tools
  participant A as ApprovalService
  participant H as Human
  AM->>API: POST /webhooks/alertmanager
  API->>INV: background investigate(incident)
  loop until submit_findings or budget hit
    INV->>M: next_turn()
    M-->>INV: tool calls
    INV->>T: read tools (logs, metrics, deploys, topology, runbooks)
    T-->>INV: results with evidence ids
    INV->>A: propose(action) [remediation tools]
    A-->>INV: pending_approval / blocked (never executed)
    INV->>M: tool results (one user message)
  end
  INV-->>API: findings, status awaiting_approval
  H->>API: POST .../approve (approver)
  API->>A: approve
  A->>A: approver allowed? not expired? policy re-check
  A->>A: Executor.execute(dry_run=True)
```

## Components

| Module | Role |
|---|---|
| `aic/domain.py` | Pydantic domain model: alerts, evidence, hypotheses, findings, action requests, incident aggregate |
| `aic/ports.py` | Protocols: `LogStore`, `MetricStore`, `DeployLog`, `Topology`, `RunbookStore`, `EnvironmentFactory`, `Executor`, `IncidentStore`, `ReasoningModel` |
| `aic/agent/tools.py` | Strict JSON tool schemas, pydantic input validation, read-tool execution, metric summarisation (baseline, change point, sharp drops) |
| `aic/agent/investigator.py` | The tool loop, budgets, evidence validation, proposals, audit and events |
| `aic/safety/policy.py` | Policy document, blast-radius model |
| `aic/safety/approvals.py` | Approval state machine, Slack Block Kit payloads, Slack signature verification |
| `aic/llm/claude.py` | Claude adapter (beta messages, adaptive thinking, effort, strict tools, prompt caching, stop-reason handling) |
| `aic/llm/fake.py` | `ScriptedInvestigator` (offline baseline) and `RogueModel` (adversarial) |
| `aic/scenarios/` | Scenario spec + seeded telemetry generator |
| `aic/adapters/replay.py` | Replay implementations of the telemetry ports |
| `aic/adapters/sqlite_store.py` | Incident store with append-only, hash-chained audit |
| `aic/postmortem.py` | Deterministic markdown postmortem |
| `evals/run_eval.py` | Scenario-replay evaluation and CI gate |

## Data flow and trust boundaries

- **Untrusted input:** alert payloads, log messages, deploy descriptions. They reach the model only
  as tool-result data. The system prompt tells the model to treat them as data, and the approval gate
  makes sure that even a fully hijacked model can only create *proposals*.
- **Side effects:** only `Executor`, called only from `ApprovalService.approve`.
- **Secrets:** `ANTHROPIC_API_KEY`, `AIC_API_TOKEN` and `AIC_SLACK_SIGNING_SECRET` come from the
  environment. Nothing is committed.

## Incident states

```mermaid
stateDiagram-v2
  [*] --> open
  open --> investigating
  investigating --> awaiting_approval: pending proposal
  investigating --> investigated: no proposal
  investigating --> budget_exhausted
  investigating --> failed: model refusal / truncation
  awaiting_approval --> mitigated: approved + executed
  awaiting_approval --> investigated: all proposals rejected
```

## Not implemented

- Live Loki / Prometheus / CI adapters. The ports exist; only the replay adapters are built.
- A live Kubernetes executor.
- Postgres incident store for multi-replica deployments.
