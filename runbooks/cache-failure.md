# Cache failure / cache stampede

## Symptoms
- Cache hit ratio collapses; database load and latency jump.
- "redis: connection refused" or a redis restart.

## Diagnosis
1. `query_metrics` cache_hit_ratio for callers and restarts/memory for redis.

## Remediation
- Redis is a datastore: no automated action. Escalate to the data platform team; shed load if needed.

## Follow-ups
- Add request coalescing for hot keys.
