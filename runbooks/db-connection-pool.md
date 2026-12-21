# Database connection pool exhaustion

## Symptoms
- "timeout acquiring connection from pool", "remaining connection slots are reserved", "too many connections".
- Pool in-use metric pinned at the pool maximum; latency climbs; database CPU may be normal.

## Diagnosis
1. `query_metrics` for `db_pool_in_use` and `db_pool_max` on the calling service.
2. Check postgres `connections` metric versus its limit.
3. Look for leaked connections (pool in use never drops) or a long-running transaction.

## Remediation
- Restart the affected deployment (`restart_deployment`) to release leaked connections (rolling, needs >= 2 replicas).
- Do not scale replicas up: every new pod opens more connections to the same database.

## Follow-ups
- Add a connection leak detector / statement timeout.
