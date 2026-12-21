# TLS certificate expiry

## Symptoms
- "x509: certificate has expired or is not yet valid", TLS handshake failures.
- `cert_days_remaining` metric at or below zero.

## Diagnosis
1. `query_metrics` cert_days_remaining for the service terminating TLS.
2. Confirm which certificate (ingress, mTLS client cert) expired.

## Remediation
- Renew and rotate the certificate (manual, via cert-manager). Restarting pods does not help until the secret is renewed.
- Escalate to the platform team.

## Follow-ups
- Alert at 21 and 7 days before expiry.
