# DNS resolution failures

## Symptoms
- "dial tcp: lookup <host>: no such host", "i/o timeout" on port 53, SERVFAIL.
- Many services fail at once on outbound calls.

## Diagnosis
1. Query logs for "lookup" across several services.
2. Check coredns restarts and recent changes to the coredns ConfigMap.

## Remediation
- Platform team action: coredns lives in kube-system and is outside this copilot's policy.

## Follow-ups
- Add synthetic DNS probes.
