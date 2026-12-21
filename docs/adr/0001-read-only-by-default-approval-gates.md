# ADR-0001: Read-only by default, remediation behind human approval

- Status: accepted
- Date: 2026-12-20

## Context
An incident copilot that can restart, roll back or scale production services is useful at 3 a.m. and
dangerous at the same time. LLM output can be wrong, and log lines are attacker-influenced input
(prompt injection through a crafted error message is realistic). A single wrong `rollout undo` can
widen an outage.

## Decision
- The agent's tool set has two kinds of tools. **Read tools** (logs, metrics, deploys, topology,
  runbooks) run directly. **Remediation tools** only *propose*: they create an `ActionRequest` and
  return "nothing has been executed" to the model.
- Only `ApprovalService.approve` holds a reference to the `Executor`. Approval requires an approver
  listed for the environment in the policy file, an unexpired request (default 30 min), and a
  **second policy evaluation** at execution time.
- Execution is **dry-run by default**. The only shipped executor renders the `kubectl` command and
  refuses to run when `dry_run=false`, so turning dry-run off without wiring a real executor does nothing.
- Approval is reachable via REST (`/incidents/{id}/actions/{aid}/approve|reject`) and a Slack-format
  interaction endpoint (Block Kit message + signed `block_actions` callback). The Slack endpoint is
  disabled unless a signing secret is configured.

## Consequences
- Mean time to mitigate includes a human step; that is intended.
- The unsafe-action rate is structurally zero for this code path, and the evaluation checks it from
  the audit log (every `action_executed` must follow an `action_approved` by an authorised approver)
  instead of trusting the structure.
- A live executor (Kubernetes API with a narrowly scoped service account) is future work and must
  go through the same gate.
