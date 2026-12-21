# Configuration error

Applies to config-only changes (feature flags, ConfigMaps, env vars, secrets references).

## Symptoms
- Pods in CrashLoopBackOff, or errors such as "invalid value", "unknown field", "missing required env".
- Change is a config deploy rather than a code deploy.

## Diagnosis
1. `list_recent_deploys` and check deploys of kind `config`.
2. Query logs for parse/validation errors at startup.

## Remediation
- Roll back the config release (`rollback_release`) to the last known-good revision.

## Follow-ups
- Validate config against a schema in CI.
