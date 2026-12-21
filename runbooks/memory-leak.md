# Memory leak and OOM kills

## Symptoms
- Memory grows steadily then drops sharply (sawtooth) as pods are OOMKilled.
- Restart counter increases; logs show "OOMKilled" or "java.lang.OutOfMemoryError".

## Diagnosis
1. `query_metrics` memory_mb and restarts for the service.
2. Correlate the start of growth with deploys; a leak may predate the incident by hours.

## Remediation
- Short term: rolling restart (`restart_deployment`) to reset memory while the leak is investigated.
- If the leak started with a recent release, roll back instead.

## Follow-ups
- Capture a heap dump from a pod before it is killed.
