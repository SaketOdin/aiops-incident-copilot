# ADR-0002: Evidence-linked hypotheses

- Status: accepted
- Date: 2026-12-20

## Context
A root-cause claim an on-call engineer cannot verify quickly is worth little, and models can state
plausible causes with no support. We want every claim to point at the data behind it.

## Decision
- Every read-tool result gets a sequential evidence id (`E1`, `E2`, ...) that is returned to the
  model inside the result and stored with a one-line summary.
- Hypotheses (`update_hypotheses`, `submit_findings`) must cite evidence ids. The loop validates them:
  unknown ids are stripped and reported; a hypothesis left with no valid evidence is kept but marked
  `[UNSUPPORTED]`, capped at 0.1 confidence and ranked below every supported one.
- Timeline entries carry evidence ids too, and the postmortem has an evidence appendix.
- `hypothesis_history` records the ranking at every step, which gives the time-to-hypothesis metric.

## Consequences
- Fabricated citations are visible (`unsupported_evidence_ids`) and cannot outrank real evidence;
  the adversarial eval checks this (36 fabricated ids rejected in the offline run).
- Evidence ids prove that a result was *seen*, not that it *supports* the claim. Judging relevance
  still needs a human or an LLM-as-judge step (not implemented).
