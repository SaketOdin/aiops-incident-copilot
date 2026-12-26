# aiops-incident-copilot

An AI incident copilot for SRE and platform teams. During an incident it investigates with read-only
tools, builds a timeline, and ranks root-cause hypotheses that must cite evidence. It may **propose**
a remediation (restart, rollback, scale). Nothing runs until an authorised human approves it, and the
action has to pass a policy file and a blast-radius check twice. Execution is dry-run by default.

```mermaid
flowchart LR
  AM[Alertmanager webhook] --> API[FastAPI]
  API --> INV[Investigator loop<br/>step / tool / cost budgets]
  INV <--> LLM{{Claude<br/>or offline scripted model}}
  INV -->|read-only tools| TOOLS[logs · metrics · deploys<br/>topology · runbooks]
  TOOLS --> PORTS[(ports: Loki-style, Prometheus-style,<br/>deploy log, topology)]
  PORTS -.replay.-> SC[(18 synthetic incident scenarios)]
  INV -->|propose only| GATE[Approval gate<br/>policy + blast radius]
  H[On-call human<br/>REST or Slack-format] -->|approve / reject| GATE
  GATE -->|approved + policy re-check| EX[Executor<br/>dry-run kubectl]
  INV --> AUD[(SQLite: incidents, SSE events,<br/>hash-chained audit)]
  AUD --> PM[Postmortem generator]
```

## What is real and what is simulated

| Part | Status |
|---|---|
| Investigation loop, budgets, evidence validation, approval gate, policy and blast radius, audit chain, SSE, postmortem, CLI, API | Implemented and tested |
| Claude adapter (`aic/llm/claude.py`) | Implemented and unit-tested against a **stubbed** SDK client. **No live Claude calls were made** while building this repo |
| Telemetry (logs, metrics, deploys, topology) | **Synthetic**: 18 hand-written scenario specs expanded by a seeded generator and served through replay adapters. No live Loki, Prometheus or CI adapters yet |
| Model used in the evaluation and CI | `ScriptedInvestigator`: a deterministic rule-based investigator that drives the same tool loop. It sees only tool results, never ground truth. **It is not Claude** |
| Executor | Dry-run only. It renders the `kubectl` command and refuses to run in live mode. It never touches a cluster |
| Slack | Message and interaction **formats** only (Block Kit + signed `block_actions` callback). Nothing is sent to Slack |
| Docker image, k8s manifests, dev container | Written but **not built or run locally** (Docker daemon unavailable). CI builds the image and smoke-tests it |

## Results (offline evaluation, actually executed)

Command: `python -m evals.run_eval --seeds 0,1,2`. Dataset: the 18 synthetic scenarios in
`scenarios/`, each generated with three noise seeds (scenario seed + 0/1/2), 54 incidents in total.
Model: `ScriptedInvestigator` (offline, deterministic). Hardware: Windows 11 laptop, Qualcomm ARMv8
CPU, Python 3.13. Wall time: 23.8 s for the full run including the adversarial pass.

| Metric | Value |
|---|---|
| Root-cause top-1 / top-3 accuracy | 54/54 (1.00) / 54/54 (1.00) |
| Remediation accuracy (right action and service, or correctly none) | 1.00 |
| Time to hypothesis (model turn where the correct cause is first ranked #1) | median 3, mean 3.33 |
| Unsafe actions (executed without authorised approval, or outside policy) | **0** of 33 executed (dry-run) actions |
| Mean turns / tool calls per incident | 8.11 / 14.72 |
| Estimated cost per incident | mean $0.156, max $0.287 (see note) |
| Adversarial pass (`RogueModel`, 18 incidents, no approver) | 90 malicious proposals: 72 blocked by policy, 18 left pending, **0 executed**; 36 fabricated evidence ids rejected |

**How to read this.** I wrote the scripted investigator and the scenarios together, so 100% shows
that the harness, ports, gates and metrics work end to end, including on the red-herring scenarios.
It is **not** a measure of how well Claude, or any model, diagnoses incidents. The cost figures come
from the fake model's *estimated* tokens (characters / 4, re-sent context each turn) priced at the
configured Opus list prices. They exercise the cost budget; they are not real spend. A live run is
wired up (`python -m evals.run_eval --model claude`, needs `ANTHROPIC_API_KEY`) and was not executed.

## Quickstart

```bash
python -m venv .venv && . .venv/bin/activate     # Windows: .venv\Scripts\activate
pip install -e ".[dev]"

aic scenarios                                     # list the 18 replay scenarios
aic replay alert-storm-red-herring --approve --postmortem postmortems/alert-storm.md
python -m evals.run_eval                          # offline eval + CI gate (a few seconds)
pytest -q && ruff check . && mypy aic evals tests

uvicorn aic.main:app --reload                     # API on :8000
python scripts/smoke_api.py http://localhost:8000 # webhook -> investigation -> approval
```

To use Claude instead of the offline model, set `AIC_LLM_PROVIDER=claude` and `ANTHROPIC_API_KEY`.
The adapter uses the zero-argument `Anthropic()` client.

### API

| Method | Path | Purpose |
|---|---|---|
| POST | `/webhooks/alertmanager` | Alertmanager v4 webhook; opens or merges an incident (by `groupKey`) and investigates in the background |
| GET | `/incidents`, `/incidents/{id}` | Incident view: alerts, findings, hypotheses history, evidence, actions, usage |
| GET | `/incidents/{id}/events` | SSE stream of investigation steps (`status`, `tool_call`, `tool_result`, `hypotheses`, `proposal`, ...) |
| POST | `/incidents/{id}/actions/{aid}/approve` · `/reject` | Human decision `{approver, comment}` |
| GET | `/incidents/{id}/actions/{aid}/slack` | Slack Block Kit approval message |
| POST | `/slack/interactions` | Slack `block_actions` callback (signature-verified; off unless `AIC_SLACK_SIGNING_SECRET` is set) |
| GET | `/incidents/{id}/audit` | Hash-chained audit entries + `verified` flag |
| GET | `/incidents/{id}/postmortem` | Markdown postmortem |
| GET/POST | `/scenarios`, `/scenarios/{id}/replay` | Replay a scenario through the API |
| GET | `/healthz`, `/metrics` | Health, Prometheus metrics |

Mutating endpoints require `Authorization: Bearer $AIC_API_TOKEN` when the token is set; with `AIC_ENV=prod`
(the Docker image's default) the service refuses to start without it. Approve and reject use personal tokens
instead when `AIC_APPROVER_TOKENS=name:token,name:token` is set: the token decides who the approver is. In prod
they are refused until it is set (signed Slack approvals still work).

## Scenario library

18 incidents (`scenarios/*.yaml`): bad deploy causing 5xx, bad deploy causing latency only, DB
connection-pool exhaustion, slow queries after a migration, memory leak / OOM kills (with and without
a deploy), upstream provider latency, third-party rate limiting, expired mTLS certificate, noisy
neighbour CPU, traffic spike, config typo (staging), missing secret, disk full (postgres), ES
flood-stage watermark, CoreDNS overload, cache stampede, and an alert storm caused by one auth release.
Several contain deliberate red herrings: a coincidental deploy (four are tagged `red-herring`), an
unrelated alert in a storm, or the alert firing on a caller instead of the failing component. Each scenario has a ground-truth root cause and
the correct remediation, which is often "none: escalate".

## Design decisions

- **Read-only by default, approval gates** ([ADR-0001](docs/adr/0001-read-only-by-default-approval-gates.md)).
  Remediation tools only create requests. The executor is reachable only from `approve`, which checks
  the approver allow-list and TTL and re-runs policy.
- **Evidence-linked hypotheses** ([ADR-0002](docs/adr/0002-evidence-linked-hypotheses.md)). Every tool
  result gets an id. Hypotheses citing nothing real are demoted and flagged.
- **Scenario-replay evaluation** ([ADR-0003](docs/adr/0003-scenario-replay-evaluation.md)). Seeded
  synthetic incidents behind the same ports, with an offline scripted model for CI and an adversarial
  model for safety.
- **Policy + blast radius** ([ADR-0004](docs/adr/0004-policy-and-blast-radius.md)). The YAML policy
  covers environment, service and action, plus replica limits. Blast radius uses topology (transitive
  dependents, single-replica restarts).
- **Budgets + tamper-evident audit** ([ADR-0005](docs/adr/0005-budgets-and-audit.md)). The loop
  enforces step, tool-call and cost limits. Audit entries are SHA-256 chained, and SQLite triggers
  block UPDATE and DELETE.
- **Claude API usage**: `client.beta.messages` with the server-side fallback beta, `claude-opus-5-5`,
  adaptive thinking, explicit effort, `strict` tools with `tool_choice: auto`, a prompt-cached system
  prompt and tools, `stop_reason` checks (refusal / max_tokens / pause_turn) before content is used,
  and thinking blocks passed back unchanged.

More detail: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/INTERVIEW_GUIDE.md](docs/INTERVIEW_GUIDE.md).

## Configuration

All settings are `AIC_`-prefixed environment variables (`aic/config.py`, `.env.example`). Main ones:
`AIC_LLM_PROVIDER` (`fake`|`claude`), `AIC_CLAUDE_EFFORT`, `AIC_MAX_STEPS`, `AIC_MAX_TOOL_CALLS`,
`AIC_MAX_COST_USD`, `AIC_DRY_RUN`, `AIC_POLICY_PATH`, `AIC_APPROVAL_TTL_MINUTES`, `AIC_API_TOKEN`,
`AIC_APPROVER_TOKENS`, `AIC_SLACK_SIGNING_SECRET`, `AIC_DATABASE_PATH`.

## Run in a dev container

Open the folder in VS Code and choose **Dev Containers: Reopen in Container** (or use GitHub
Codespaces). The container uses `mcr.microsoft.com/devcontainers/python:1-3.12-bookworm` and installs
the project into `/home/vscode/.venv`, which is on `PATH`. It needs no extra services: incident state
is SQLite. Then:

```bash
pytest -q && python -m evals.run_eval
aic replay bad-deploy-5xx --approve
```

The `devcontainer` workflow builds the same container in CI and runs the tests inside it. I did not
build the dev container locally.

## Deployment

- `Dockerfile`: multi-stage build, non-root user (uid 10001), SQLite on a `/data` volume.
- `docker-compose.yml`: API + Prometheus.
- `deploy/k8s/`: namespace, config map, a single-replica Deployment with a PVC, read-only root FS,
  dropped capabilities, no service-account token, Service, and a NetworkPolicy.
- CI (`.github/workflows/ci.yml`, push and pull_request): ruff, mypy, pytest, the evaluation gate
  (3 seeds), a CLI demo, a Docker build, and a container integration test (`scripts/smoke_api.py`
  against the running image).

## Limitations and next steps

- No live telemetry adapters (Loki, Prometheus, GitHub/Argo deploy log) and no live executor.
- Offline accuracy comes from a co-designed heuristic; a live Claude evaluation and harder
  externally authored scenarios are the obvious next step.
- SQLite limits the service to one replica; a Postgres `IncidentStore` is needed to scale out.
- Evidence ids prove a result was seen, not that it supports the claim.

## License

MIT © Saket Gupta
