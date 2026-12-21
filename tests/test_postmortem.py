from __future__ import annotations

from aic.container import Container
from aic.postmortem import render_postmortem


def test_postmortem_from_replayed_incident(container: Container) -> None:
    tel = container.envs.telemetry("bad-deploy-5xx")
    inc = container.incidents.replay(tel.alerts, "pm")
    for a in container.store.list_actions(inc.id):
        container.approvals.approve(a.id, "oncall-sre")
    stored = container.store.get_incident(inc.id)
    assert stored is not None
    inc = stored
    md = render_postmortem(inc, container.store.list_actions(inc.id), container.store.audit_entries(inc.id))
    assert md.startswith("# Postmortem: HighErrorRate on checkout")
    for section in ("## Summary", "## Impact", "## Timeline (UTC)", "## Root cause", "## Remediation",
                    "## Evidence appendix"):
        assert section in md
    assert "**bad_deploy** in **checkout**" in md
    assert "rollout undo deployment/checkout" in md and "dry run" in md
    assert "hash chain verified" in md
