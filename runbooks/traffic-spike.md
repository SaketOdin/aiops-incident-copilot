# Traffic spike / capacity saturation

## Symptoms
- Request rate (`rps`) well above normal, CPU near saturation, latency rising, no error-type change.
- No recent deploy correlates.

## Diagnosis
1. Compare `rps` with the previous hours.
2. Check whether traffic is legitimate (campaign) or abusive (single client).

## Remediation
- Scale out (`scale_replicas`) within the policy maximum.

## Follow-ups
- Review HPA targets and max replicas.
