# ADR-0004: Policy file and blast-radius model

- Status: accepted
- Date: 2026-12-20

## Context
Human approval alone is not enough: approvers are tired, and some actions should never be offered.
We need machine-checkable limits that are reviewed like code.

## Decision
- `policies/default.yaml` lists, per environment: authorised approvers, denied tiers (datastore,
  platform, external) and services, a per-service allow-list of actions with `max_replicas`, the
  minimum replicas for a rolling restart, a maximum scale factor per step, and a maximum
  dependents fraction.
- Blast radius is computed from the service topology: the target plus everything that transitively
  depends on it, the share of app services affected, and an outage risk (restart of a single
  replica = high; rollback = medium; scale-down = medium). High risk is denied.
- Policy is evaluated when the action is proposed (the model learns immediately and is told not to
  work around it) and again right before execution.
- Denied proposals are stored as `blocked` and can never be approved.

## Consequences
- Policy changes go through code review. Tightening a policy affects pending requests immediately
  (the re-check rejects them), as a test shows.
- The topology is static per scenario; in production it would come from the service catalogue or
  the cluster, and stale topology would weaken the blast-radius check.
- Incident state is in SQLite (single replica). Running several API replicas needs a shared store
  such as Postgres behind the same `IncidentStore` port.
