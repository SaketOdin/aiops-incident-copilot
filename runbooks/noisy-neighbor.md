# Noisy neighbour / CPU contention

## Symptoms
- CPU throttling rises (`cpu_throttled_pct`) while request rate is flat.
- Another workload on the same node pool (e.g. a batch job) started using a lot of CPU.

## Diagnosis
1. Compare `cpu_throttled_pct` and `rps` for the affected service.
2. Check other services on the same node pool (see topology `node_pool`).

## Remediation
- Scale out the affected service (`scale_replicas`) so load spreads to more nodes.
- Longer term: move the batch workload to its own node pool, set CPU limits.

## Follow-ups
- Add resource quotas to the shared-batch pool.
