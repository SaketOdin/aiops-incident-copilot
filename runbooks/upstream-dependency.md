# Upstream / third-party dependency degradation

## Symptoms
- Latency or errors in calls to an external provider (payment service provider, email provider).
- "deadline exceeded calling", "upstream timed out", HTTP 429 / 503 from the provider.
- Our own service CPU and memory are normal.

## Diagnosis
1. `query_metrics` upstream_latency_ms for the calling service.
2. Check the provider status page; compare with other callers.

## Remediation
- No safe automated action: restarting or rolling back our service does not fix a provider outage.
- Escalate to the dependency owner; enable degraded mode / circuit breaker if available.

## Follow-ups
- Tune timeouts and add a circuit breaker with a fallback.
