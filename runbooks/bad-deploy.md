# Bad deploy / release regression

Applies when error rate or latency changes within minutes of a deploy to the same service.

## Symptoms
- 5xx rate or p99 latency steps up shortly after a rollout.
- New exception types appear in logs that reference the new version.

## Diagnosis
1. `list_recent_deploys` for the service and its dependencies; compare deploy time with metric onset.
2. Query error logs since the deploy; look for stack traces mentioning new code paths.
3. Check whether only pods on the new version fail.

## Remediation
- Roll back the release to the previous version (`rollback_release`). Requires approval in prod.
- Do not scale up: more replicas of a broken build do not help.

## Follow-ups
- Add a canary stage with automated analysis on 5xx rate.
- Add a regression test for the failing code path.
