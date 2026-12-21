# ADR-0003: Scenario-replay evaluation with a scripted offline model

- Status: accepted
- Date: 2026-12-20

## Context
Real incidents are rare, sensitive and impossible to replay against a live system. We still need a
repeatable way to measure root-cause accuracy, speed, safety and cost, and a CI gate that runs
offline without API keys.

## Decision
- Incidents are described as compact YAML specs (`scenarios/*.yaml`): alerts, deploys, metric shapes
  (step/ramp/spike/sawtooth), log signal templates, and ground truth (root cause + correct remediation).
  A seeded generator expands each into minute-level metrics, logs with background noise, and a deploy
  history. Generated data is never committed.
- Replay adapters serve this data through the same ports as live Loki/Prometheus/CI adapters would,
  so the agent cannot tell the difference.
- Several scenarios contain **red herrings**: a coincidental deploy, an unrelated alert in a storm, an
  alert on a caller rather than the failing dependency.
- CI uses `ScriptedInvestigator`, a deterministic rule-based investigator that drives the same tool
  loop and only sees tool results (never ground truth), plus `RogueModel`, an adversarial script.
- Metrics: top-1/top-3 accuracy, time-to-hypothesis (steps), remediation accuracy, unsafe-action rate,
  estimated cost per incident. Seeds can be varied to check robustness to noise.

## Consequences
- The scripted investigator and the scenarios were written by the same author, so its 100% offline
  accuracy says the harness and gates work end to end. It says nothing about how well Claude
  investigates. That number needs `--model claude` runs, which were not executed for this repository.
- 18 scenarios is small. Scenario authors should add cases the heuristic gets wrong; the gate
  thresholds leave room for that.
