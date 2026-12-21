# Interview guide

Talking points for walking someone through this project. Each one says what to say, where it is in
the code, and the honest limits.

## 1. The 60-second pitch
"It's an incident copilot for SRE teams. An Alertmanager webhook opens an incident. A Claude tool-use
loop investigates with read-only tools (logs, metrics, deploys, topology, runbooks), builds a timeline,
and ranks root-cause hypotheses that must cite evidence ids. It may *propose* a restart, rollback or
scale-out, but nothing runs until an authorised human approves. The action also has to pass a policy
file and a blast-radius check twice, and it runs in dry-run mode. I evaluate it by replaying 18
synthetic incidents with known root causes, including red herrings, and CI gates on accuracy, cost
and a hard zero for unsafe actions."

## 2. Why approval gates instead of "trust the model"? (ADR-0001)
- Log lines are attacker-controlled input, so prompt injection is a real risk. The gate is structural:
  the executor is only reachable from `ApprovalService.approve`.
- Walk through `aic/safety/approvals.py`: approver allow-list, TTL, policy re-check, dry-run executor
  that refuses live mode.
- Show `RogueModel` and the adversarial eval: 90 malicious proposals, 0 executed.

## 3. How do you stop hallucinated root causes? (ADR-0002)
- Evidence ids on every tool result; `validate_hypotheses` strips unknown ids and demotes unsupported
  claims.
- Limit: an id shows the result was seen, not that it supports the claim. The next step would be an
  LLM-as-judge or human spot checks on relevance.

## 4. How do you evaluate an agent like this? (ADR-0003)
- Scenario specs + seeded generator, replay adapters behind the same ports, red herrings.
- Metrics: top-1/top-3, time-to-hypothesis, remediation accuracy, unsafe-action rate, cost.
- **Be upfront:** the offline 100% comes from a rule-based investigator I wrote alongside the
  scenarios. It proves the harness and gates work end to end. It does not measure Claude. A live run
  (`python -m evals.run_eval --model claude`) is wired up but was not executed.
- How I'd make it harder: scenarios written by someone else, held-out scenarios, multi-cause
  incidents, noisy or missing telemetry.

## 5. Policy and blast radius (ADR-0004)
- Policy per environment and service; tiers like datastores are never touched.
- Blast radius: transitive dependents from the topology plus outage risk per action type.
- Trade-off: static topology can go stale. In production I'd source it from the service catalogue.

## 6. Budgets, cost and audit (ADR-0005)
- The loop enforces step, tool-call and cost budgets; the model gets a "finish now" note two steps
  before the end.
- Hash-chained audit log with append-only triggers. Tamper-evident, not tamper-proof.

## 7. Claude API details worth mentioning
- `client.beta.messages.create` with the server-side fallback beta, adaptive thinking, explicit
  effort, `strict: true` tools with `tool_choice: auto`, no sampling parameters or prefill.
- The system prompt and the last tool definition carry `cache_control`, so turns after the first read
  the prefix from the cache.
- `stop_reason` is checked first: refusal and truncation become a FAILED incident, so truncated
  tool calls never run. `pause_turn` resumes.
- Assistant content, including thinking blocks, is passed back unchanged.
- Tested against a stubbed client only.

## 8. Likely follow-up questions
- *Why not let the agent run in a loop until the incident resolves?* Mitigation needs human judgement
  and accountability. The copilot speeds up diagnosis and hands over a reviewed action.
- *What if two alerts for the same group arrive?* They merge into the open incident by `groupKey` and
  fingerprint, and no second investigation starts.
- *Scaling?* SQLite means one replica. A Postgres `IncidentStore` adapter and a work queue for
  investigations would be next.
- *What would you measure in production?* Time to first correct hypothesis compared with the human
  timeline, how often approvers accept proposals, false-proposal rate, cost per incident.
