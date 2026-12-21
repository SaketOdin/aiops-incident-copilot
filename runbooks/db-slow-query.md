# Slow database queries

## Symptoms
- "slow query", "statement timeout", sequential scans after a schema migration.
- Database CPU high, query latency high, connections normal.

## Diagnosis
1. Check recent migrations / deploys that change queries.
2. Query database logs for slow statements.

## Remediation
- If a release introduced the query, roll back that release (`rollback_release`).

## Follow-ups
- Run EXPLAIN on new queries in CI against production-sized data.
