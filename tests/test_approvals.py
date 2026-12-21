from __future__ import annotations

import hashlib
import hmac
from datetime import timedelta

import pytest

from aic.adapters.executor import DryRunExecutor, render_command
from aic.container import Container
from aic.domain import ActionStatus, Incident, RemediationAction
from aic.safety.approvals import ApprovalError, slack_approval_message, verify_slack_signature


def _incident(c: Container, scenario: str = "bad-deploy-5xx") -> Incident:
    tel = c.envs.telemetry(scenario)
    return c.incidents.open_incident(tel.alerts, f"t:{scenario}")


def _propose(c: Container, inc: Incident, kind: str = "rollback_release", service: str = "checkout", **kw: object):
    env, _ = c.envs.for_alerts(inc.alerts)
    action = RemediationAction(kind=kind, service=service, env=inc.env, **kw)  # type: ignore[arg-type]
    return c.approvals.propose(inc, action, "test", ["E1"], env.topology, step=1)


def test_pending_then_approved_executes_dry_run(container: Container) -> None:
    inc = _incident(container)
    req = _propose(container, inc)
    assert req.status == ActionStatus.PENDING
    assert isinstance(container.executor, DryRunExecutor) and container.executor.executed == []
    done = container.approvals.approve(req.id, "oncall-sre", "go")
    assert done.status == ActionStatus.EXECUTED
    assert done.execution is not None and done.execution.dry_run
    assert done.execution.command == "kubectl -n shop rollout undo deployment/checkout"
    assert len(container.executor.executed) == 1
    kinds = [e["kind"] for e in container.store.audit_entries(inc.id)]
    assert kinds.index("action_approved") < kinds.index("action_executed")
    assert container.store.get_incident(inc.id).status.value == "mitigated"  # type: ignore[union-attr]


def test_blocked_action_can_never_be_approved(container: Container) -> None:
    inc = _incident(container)
    req = _propose(container, inc, "restart_deployment", "postgres")
    assert req.status == ActionStatus.BLOCKED
    with pytest.raises(ApprovalError) as e:
        container.approvals.approve(req.id, "oncall-sre")
    assert e.value.status_code == 409
    assert container.executor.executed == []  # type: ignore[attr-defined]


def test_unauthorised_approver_is_refused(container: Container) -> None:
    inc = _incident(container)
    req = _propose(container, inc)
    with pytest.raises(ApprovalError) as e:
        container.approvals.approve(req.id, "random-dev")
    assert e.value.status_code == 403
    assert container.store.get_action(req.id).status == ActionStatus.PENDING  # type: ignore[union-attr]
    assert "approval_denied" in [x["kind"] for x in container.store.audit_entries(inc.id)]


def test_reject_and_double_decision(container: Container) -> None:
    inc = _incident(container)
    req = _propose(container, inc)
    assert container.approvals.reject(req.id, "oncall-sre", "not now").status == ActionStatus.REJECTED
    with pytest.raises(ApprovalError):
        container.approvals.approve(req.id, "oncall-sre")


def test_expired_request(container: Container) -> None:
    inc = _incident(container)
    req = _propose(container, inc)
    req.created_at = req.created_at - timedelta(hours=2)
    container.store.save_action(req)
    with pytest.raises(ApprovalError, match="expired"):
        container.approvals.approve(req.id, "oncall-sre")
    assert container.store.get_action(req.id).status == ActionStatus.REJECTED  # type: ignore[union-attr]


def test_policy_recheck_at_execution(container: Container) -> None:
    inc = _incident(container)
    req = _propose(container, inc)
    container.policy.document.environments["prod"].services["checkout"].actions = []  # policy tightened
    with pytest.raises(ApprovalError, match="re-check"):
        container.approvals.approve(req.id, "oncall-sre")
    assert container.executor.executed == []  # type: ignore[attr-defined]


def test_executor_refuses_live_mode() -> None:
    ex = DryRunExecutor()
    res = ex.execute(RemediationAction(kind="scale_replicas", service="s", env="prod", replicas=3), "ns", False)
    assert not res.ok and ex.executed == []
    assert render_command(RemediationAction(kind="restart_deployment", service="s", env="prod"), "ns") == \
        "kubectl -n ns rollout restart deployment/s"


def test_slack_message_format(container: Container) -> None:
    inc = _incident(container)
    req = _propose(container, inc)
    msg = slack_approval_message(req, inc, "http://x")
    actions = [b for b in msg["blocks"] if b["type"] == "actions"][0]
    ids = [e["action_id"] for e in actions["elements"]]
    assert ids == ["aic_approve", "aic_reject"]
    assert all(e["value"] == req.id for e in actions["elements"])
    blocked = _propose(container, inc, "restart_deployment", "postgres")
    assert not [b for b in slack_approval_message(blocked, inc)["blocks"] if b["type"] == "actions"]


def test_slack_signature() -> None:
    secret = "-".join(["unit", "test", "signing"])  # built at runtime, not a real secret
    body = b"payload=%7B%7D"
    ts = "1700000000"
    sig = "v0=" + hmac.new(secret.encode(), b"v0:" + ts.encode() + b":" + body, hashlib.sha256).hexdigest()
    assert verify_slack_signature(secret, ts, body, sig, now=1700000010)
    assert not verify_slack_signature(secret, ts, body + b"x", sig, now=1700000010)
    assert not verify_slack_signature(secret, ts, body, sig, now=1700009999)  # replay window
    assert not verify_slack_signature(secret, "nan", body, sig)
