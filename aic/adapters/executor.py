"""Executor adapters. Only ``ApprovalService`` calls these, and only for approved actions.

No adapter here talks to a real cluster. ``DryRunExecutor`` renders the exact ``kubectl``
command that *would* run and records it; it refuses non-dry-run execution so that flipping
``AIC_DRY_RUN=false`` without wiring a real executor cannot silently do anything.
"""

from __future__ import annotations

import shlex

from aic.domain import ExecutionResult, RemediationAction


def render_command(action: RemediationAction, namespace: str) -> str:
    deploy = f"deployment/{action.service}"
    if action.kind == "restart_deployment":
        args = ["kubectl", "-n", namespace, "rollout", "restart", deploy]
    elif action.kind == "rollback_release":
        # target_version is recorded on the request for the approver; undo returns to the previous revision
        args = ["kubectl", "-n", namespace, "rollout", "undo", deploy]
    else:
        args = ["kubectl", "-n", namespace, "scale", deploy, f"--replicas={action.replicas}"]
    return shlex.join(args)


class DryRunExecutor:
    def __init__(self) -> None:
        self.executed: list[tuple[RemediationAction, str]] = []

    def execute(self, action: RemediationAction, namespace: str, dry_run: bool) -> ExecutionResult:
        command = render_command(action, namespace)
        if not dry_run:
            return ExecutionResult(ok=False, dry_run=False, command=command,
                                   detail="no live executor is configured; refusing to run")
        self.executed.append((action, command))
        return ExecutionResult(ok=True, dry_run=True, command=command, detail="dry run: command not executed")
