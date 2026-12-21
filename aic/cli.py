"""CLI: list and replay scenarios, approve proposals, write postmortems, run the API."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from aic.config import Settings
from aic.container import build_container
from aic.postmortem import render_postmortem


def _replay(args: argparse.Namespace) -> int:
    settings = Settings(database_path=args.db, llm_provider=args.model)
    c = build_container(settings)
    try:
        if args.scenario not in c.library.ids():
            print(f"unknown scenario {args.scenario!r}; try `aic scenarios`", file=sys.stderr)
            return 2
        sc = c.library.get(args.scenario)
        tel = c.envs.telemetry(sc.id)
        print(f"== Replaying {sc.id}: {sc.title} ({sc.env}, synthetic data)")
        inc = c.incidents.replay(tel.alerts, f"cli:{sc.id}")
        for ev in c.store.events_since(inc.id, 0):
            d = ev.data
            if ev.kind == "tool_result":
                print(f"  [step {ev.step}] {d.get('evidence_id', 'ERR')}: {d.get('summary') or d.get('error')}")
            elif ev.kind == "hypotheses":
                tops = ", ".join(f"#{h['rank']} {h['category']}/{h['service']} ({h['confidence']})"
                                 for h in d["hypotheses"])
                print(f"  [step {ev.step}] hypotheses: {tops}")
            elif ev.kind == "proposal":
                print(f"  [step {ev.step}] PROPOSED {d['action']['kind']} {d['action']['service']} -> {d['status']}"
                      f" ({'; '.join(d['reasons'])})")
            elif ev.kind in ("budget", "error"):
                print(f"  [step {ev.step}] {ev.kind.upper()}: {d}")
        f = inc.findings
        print(f"== Status: {inc.status.value}; {inc.usage.steps} turns, {inc.usage.tool_calls} tool calls, "
              f"est. ${inc.usage.cost_usd:.4f}")
        if f:
            print(f"== Summary: {f.summary}")
            print(f"== Next step ({f.next_step.kind}): {f.next_step.description}")
        gt = sc.ground_truth
        print(f"== Ground truth: {gt.root_cause.category}/{gt.root_cause.service}; "
              f"remediation {gt.remediation.action} {gt.remediation.service or ''}")
        if args.approve:
            for a in c.store.list_actions(inc.id):
                if a.status.value == "pending":
                    done = c.approvals.approve(a.id, args.approver, "approved from CLI")
                    cmd = done.execution.command if done.execution else ""
                    mode = "dry run" if done.dry_run else "live"
                    print(f"== Approved by {args.approver}: {done.status.value} -> {cmd} ({mode})")
        if args.postmortem:
            inc = c.store.get_incident(inc.id) or inc
            text = render_postmortem(inc, c.store.list_actions(inc.id), c.store.audit_entries(inc.id))
            path = Path(args.postmortem)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
            print(f"== Postmortem written to {path}")
        if args.json:
            print(json.dumps(c.store.get_incident(inc.id).model_dump(mode="json"), indent=2)[:20000])  # type: ignore[union-attr]
        return 0
    finally:
        c.close()


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="aic", description="AI incident copilot")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("scenarios", help="list replay scenarios")
    r = sub.add_parser("replay", help="replay a scenario through the full investigation loop")
    r.add_argument("scenario")
    r.add_argument("--model", choices=["fake", "claude"], default="fake")
    r.add_argument("--db", default=":memory:")
    r.add_argument("--approve", action="store_true", help="simulate on-call approval of pending actions")
    r.add_argument("--approver", default="oncall-sre")
    r.add_argument("--postmortem", help="write a markdown postmortem to this path")
    r.add_argument("--json", action="store_true")
    s = sub.add_parser("serve", help="run the API")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8000)
    args = p.parse_args(argv)

    if args.cmd == "scenarios":
        c = build_container(Settings(database_path=":memory:"))
        for sc in c.library.all():
            print(f"{sc.id:32s} {sc.env:8s} {sc.title}")
        c.close()
        return 0
    if args.cmd == "replay":
        return _replay(args)
    import uvicorn

    uvicorn.run("aic.main:app", host=args.host, port=args.port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
