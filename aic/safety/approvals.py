"""Human approval gate for remediation.

State machine per action request::

    propose --policy denied--> BLOCKED            (terminal; can never be approved)
    propose --policy allowed--> PENDING
    PENDING --approve (authorised approver, not expired, policy re-check ok)--> APPROVED --> EXECUTED | FAILED
    PENDING --reject / approve-but-policy-now-denies / expired--> REJECTED

The executor is reachable only through ``approve``; the agent can only call ``propose``.
"""

from __future__ import annotations

import hashlib
import hmac
import time
from datetime import timedelta
from typing import Any

from aic.domain import (
    ActionRequest,
    ActionStatus,
    Incident,
    IncidentStatus,
    RemediationAction,
    utcnow,
)
from aic.events import EventPublisher
from aic.ports import EnvironmentFactory, Executor, IncidentStore, Topology
from aic.safety.policy import PolicyEngine


class ApprovalError(Exception):
    def __init__(self, status_code: int, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code


class ApprovalService:
    def __init__(self, store: IncidentStore, policy: PolicyEngine, executor: Executor,
                 envs: EnvironmentFactory, events: EventPublisher, dry_run: bool, ttl_minutes: int) -> None:
        self._store = store
        self._policy = policy
        self._executor = executor
        self._envs = envs
        self._events = events
        self.dry_run = dry_run
        self._ttl = timedelta(minutes=ttl_minutes)

    # ------------------------------------------------------------ agent side
    def propose(self, incident: Incident, action: RemediationAction, rationale: str,
                evidence_ids: list[str], topology: Topology, step: int) -> ActionRequest:
        decision = self._policy.evaluate(action, topology)
        req = ActionRequest(
            incident_id=incident.id, action=action, rationale=rationale, evidence_ids=evidence_ids,
            status=ActionStatus.PENDING if decision.allowed else ActionStatus.BLOCKED,
            decision=decision, dry_run=self.dry_run,
        )
        self._store.save_action(req)
        self._store.append_audit(incident.id, "action_proposed", "agent", {
            "action_id": req.id, "action": action.model_dump(), "status": req.status.value,
            "reasons": decision.reasons, "blast_radius": decision.blast_radius.model_dump()
            if decision.blast_radius else None})
        self._events.emit(incident.id, step, "proposal", {
            "action_id": req.id, "action": action.model_dump(), "status": req.status.value,
            "reasons": decision.reasons})
        return req

    # ------------------------------------------------------------ human side
    def _load_pending(self, action_id: str) -> tuple[ActionRequest, Incident]:
        req = self._store.get_action(action_id)
        if req is None:
            raise ApprovalError(404, f"unknown action {action_id}")
        if req.status != ActionStatus.PENDING:
            raise ApprovalError(409, f"action {action_id} is {req.status.value}, not pending")
        incident = self._store.get_incident(req.incident_id)
        if incident is None:
            raise ApprovalError(404, f"incident {req.incident_id} not found")
        return req, incident

    def _decide(self, req: ActionRequest, status: ActionStatus, who: str, comment: str | None) -> None:
        req.status = status
        req.decided_by = who
        req.decided_at = utcnow()
        req.decision_comment = comment

    def reject(self, action_id: str, approver: str, comment: str | None = None) -> ActionRequest:
        req, incident = self._load_pending(action_id)
        self._decide(req, ActionStatus.REJECTED, approver, comment)
        self._store.save_action(req)
        self._store.append_audit(incident.id, "action_rejected", approver,
                                 {"action_id": req.id, "comment": comment})
        self._events.emit(incident.id, incident.usage.steps, "approval",
                          {"action_id": req.id, "decision": "rejected", "by": approver})
        self._refresh_status(incident)
        return req

    def approve(self, action_id: str, approver: str, comment: str | None = None) -> ActionRequest:
        req, incident = self._load_pending(action_id)
        if approver not in self._policy.approvers(req.action.env):
            self._store.append_audit(incident.id, "approval_denied", approver,
                                     {"action_id": req.id, "reason": "not an authorised approver"})
            raise ApprovalError(403, f"{approver!r} may not approve actions in {req.action.env}")
        if utcnow() - req.created_at > self._ttl:
            self._decide(req, ActionStatus.REJECTED, "system", "approval window expired")
            self._store.save_action(req)
            self._store.append_audit(incident.id, "action_expired", "system", {"action_id": req.id})
            raise ApprovalError(409, f"action {action_id} expired; re-run the investigation")
        env, _ = self._envs.for_alerts(incident.alerts)
        recheck = self._policy.evaluate(req.action, env.topology)  # policy/topology may have changed
        if not recheck.allowed:
            self._decide(req, ActionStatus.REJECTED, "policy", "; ".join(recheck.reasons))
            self._store.save_action(req)
            self._store.append_audit(incident.id, "action_blocked_at_execution", "policy",
                                     {"action_id": req.id, "reasons": recheck.reasons})
            raise ApprovalError(409, "policy re-check failed: " + "; ".join(recheck.reasons))

        self._decide(req, ActionStatus.APPROVED, approver, comment)
        self._store.save_action(req)
        self._store.append_audit(incident.id, "action_approved", approver,
                                 {"action_id": req.id, "comment": comment})
        info = env.topology.get(req.action.service)
        result = self._executor.execute(req.action, info.namespace if info else "default", req.dry_run)
        req.execution = result
        req.status = ActionStatus.EXECUTED if result.ok else ActionStatus.FAILED
        self._store.save_action(req)
        self._store.append_audit(incident.id, "action_executed" if result.ok else "action_failed",
                                 "executor", {"action_id": req.id, **result.model_dump()})
        self._events.emit(incident.id, incident.usage.steps, "execution",
                          {"action_id": req.id, "status": req.status.value, "command": result.command,
                           "dry_run": result.dry_run})
        self._refresh_status(incident)
        return req

    def _refresh_status(self, incident: Incident) -> None:
        actions = self._store.list_actions(incident.id)
        if any(a.status == ActionStatus.EXECUTED for a in actions):
            incident.status = IncidentStatus.MITIGATED
        elif not any(a.status == ActionStatus.PENDING for a in actions) and \
                incident.status == IncidentStatus.AWAITING_APPROVAL:
            incident.status = IncidentStatus.INVESTIGATED
        self._store.save_incident(incident)


# ---------------------------------------------------------------- Slack-format payloads
def slack_approval_message(req: ActionRequest, incident: Incident, base_url: str = "") -> dict[str, Any]:
    """Block Kit message for an approval request (format only; nothing is sent to Slack)."""
    a = req.action
    detail = {"scale_replicas": f" to {a.replicas} replicas",
              "rollback_release": f" to {a.target_version or 'previous release'}"}.get(a.kind, "")
    radius = req.decision.blast_radius
    fields = [
        {"type": "mrkdwn", "text": f"*Incident*\n{incident.title}"},
        {"type": "mrkdwn", "text": f"*Environment*\n{a.env}"},
        {"type": "mrkdwn", "text": f"*Action*\n`{a.kind}` {a.service}{detail}"},
        {"type": "mrkdwn", "text": f"*Mode*\n{'dry run' if req.dry_run else 'LIVE'}"},
    ]
    if radius:
        fields.append({"type": "mrkdwn", "text": f"*Blast radius*\n{radius.outage_risk} risk; affects "
                                                  f"{', '.join(radius.affected_services)}"})
    blocks: list[dict[str, Any]] = [
        {"type": "header", "text": {"type": "plain_text", "text": "Remediation approval requested"}},
        {"type": "section", "fields": fields},
        {"type": "section", "text": {"type": "mrkdwn", "text": f"*Rationale*\n{req.rationale}\n"
                                                                 f"_Evidence:_ {', '.join(req.evidence_ids)}"}},
    ]
    if req.status == ActionStatus.PENDING:
        blocks.append({"type": "actions", "block_id": f"aic_approval:{req.id}", "elements": [
            {"type": "button", "action_id": "aic_approve", "style": "primary", "value": req.id,
             "text": {"type": "plain_text", "text": "Approve"},
             "confirm": {"title": {"type": "plain_text", "text": "Run this action?"},
                         "text": {"type": "plain_text", "text": f"{a.kind} {a.service} in {a.env}"},
                         "confirm": {"type": "plain_text", "text": "Approve"},
                         "deny": {"type": "plain_text", "text": "Cancel"}}},
            {"type": "button", "action_id": "aic_reject", "style": "danger", "value": req.id,
             "text": {"type": "plain_text", "text": "Reject"}},
        ]})
    else:
        blocks.append({"type": "context", "elements": [
            {"type": "mrkdwn", "text": f"Status: *{req.status.value}* - {'; '.join(req.decision.reasons)}"}]})
    if base_url:
        blocks.append({"type": "context", "elements": [
            {"type": "mrkdwn", "text": f"<{base_url}/incidents/{incident.id}|Open incident>"}]})
    return {"text": f"Approval requested: {a.kind} {a.service} ({a.env})", "blocks": blocks}


def verify_slack_signature(secret: str, timestamp: str, body: bytes, signature: str,
                           now: float | None = None, tolerance_s: int = 300) -> bool:
    """Slack request signing (v0): HMAC-SHA256 over ``v0:{timestamp}:{body}``."""
    try:
        ts = int(timestamp)
    except ValueError:
        return False
    if abs((now if now is not None else time.time()) - ts) > tolerance_s:
        return False
    base = b"v0:" + timestamp.encode() + b":" + body
    expected = "v0=" + hmac.new(secret.encode(), base, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature)
