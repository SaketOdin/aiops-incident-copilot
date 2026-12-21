# ADR-0005: Hard budgets and a hash-chained audit trail

- Status: accepted
- Date: 2026-12-20

## Context
Agent loops can run long and get expensive, and after an incident people need to know exactly what
the copilot saw, proposed and did.

## Decision
- The loop, not the model, enforces three budgets: model turns (default 12), non-control tool calls
  (40) and estimated cost (USD 2.00 from token usage and configured prices). Two steps before the end
  the model is told to finish; when a budget is hit the incident becomes `budget_exhausted` with the
  last recorded hypotheses and an "escalate" next step.
- Every model turn (usage, text, tool calls), tool call (input, evidence id, summary), hypothesis
  update, proposal, policy decision, approval, rejection and execution is appended to an audit table.
  Each entry stores the SHA-256 of the previous entry for the incident; SQLite triggers reject
  UPDATE and DELETE. `GET /incidents/{id}/audit` returns the entries and a `verified` flag.

## Consequences
- Tampering by someone with database access is detectable, not preventable; shipping entries to
  append-only external storage would be the next step.
- Offline cost numbers use estimated tokens (characters / 4) from the scripted model, so they test
  the budget logic, not real spend.
