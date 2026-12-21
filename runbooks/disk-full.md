# Disk full

## Symptoms
- "No space left on device", write failures, database refusing writes.
- `disk_used_pct` near 100.

## Diagnosis
1. `query_metrics` disk_used_pct on the datastore or service.
2. Identify what is growing (WAL, logs, temp files).

## Remediation
- Manual cleanup or volume expansion by the owning team. No automated action is allowed on datastores.

## Follow-ups
- Alert on disk growth rate, not only on a fixed threshold.
