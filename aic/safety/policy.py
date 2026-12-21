"""Action policy and blast-radius model.

``PolicyEngine.evaluate`` is pure: (action, topology) -> decision with reasons. It is called when
an action is proposed (so the agent learns immediately that something is not allowed) and again
right before an approved action executes (policy or topology may have changed since).
"""

from __future__ import annotations

from pathlib import Path

import yaml
from pydantic import BaseModel, Field

from aic.domain import BlastRadius, PolicyDecision, RemediationAction
from aic.ports import Topology


class ServiceRule(BaseModel):
    actions: list[str] = Field(default_factory=list)
    max_replicas: int = 8


class EnvPolicy(BaseModel):
    approvers: list[str] = Field(default_factory=list)
    deny_tiers: list[str] = Field(default_factory=list)
    deny_services: list[str] = Field(default_factory=list)
    min_replicas_for_restart: int = 2
    max_dependents_fraction: float = 0.5
    max_scale_factor: float = 2.0
    min_replicas: int = 2
    services: dict[str, ServiceRule] = Field(default_factory=dict)

    def rule_for(self, service: str) -> ServiceRule:
        return self.services.get(service) or self.services.get("default") or ServiceRule()


class PolicyDocument(BaseModel):
    version: int = 1
    environments: dict[str, EnvPolicy]

    @classmethod
    def load(cls, path: Path) -> PolicyDocument:
        return cls.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")))


def transitive_dependents(topology: Topology, service: str) -> list[str]:
    seen: set[str] = set()
    stack = [service]
    while stack:
        info = topology.get(stack.pop())
        if info is None:
            continue
        for dep in info.dependents:
            if dep not in seen and dep != service:
                seen.add(dep)
                stack.append(dep)
    return sorted(seen)


def blast_radius(action: RemediationAction, topology: Topology, env: EnvPolicy) -> BlastRadius:
    info = topology.get(action.service)
    dependents = transitive_dependents(topology, action.service)
    app_services = [s for s in topology.services() if s.tier == "app" and s.name != action.service]
    fraction = len(dependents) / max(1, len(app_services))
    reasons: list[str] = []
    risk = "low"
    replicas = info.replicas if info else 0
    if action.kind == "restart_deployment":
        if replicas < env.min_replicas_for_restart:
            risk = "high"
            reasons.append(f"rolling restart with {replicas} replica(s) takes the service fully down")
        else:
            reasons.append(f"rolling restart across {replicas} replicas")
    elif action.kind == "rollback_release":
        risk = "medium"
        reasons.append("rollback replaces every pod with the previous version")
    elif action.kind == "scale_replicas":
        target = action.replicas or 0
        if target < replicas:
            risk = "medium"
            reasons.append(f"scale down {replicas}->{target} removes capacity")
        else:
            reasons.append(f"scale up {replicas}->{target} adds capacity")
    if fraction > env.max_dependents_fraction and risk != "low":
        risk = "high"
    if dependents:
        reasons.append(f"{len(dependents)} service(s) depend on {action.service}: {', '.join(dependents)}")
    return BlastRadius(affected_services=[action.service, *dependents], dependents_fraction=round(fraction, 3),
                       outage_risk=risk,  # type: ignore[arg-type]
                       reasons=reasons)


class PolicyEngine:
    def __init__(self, document: PolicyDocument) -> None:
        self.document = document

    def approvers(self, env: str) -> list[str]:
        policy = self.document.environments.get(env)
        return policy.approvers if policy else []

    def evaluate(self, action: RemediationAction, topology: Topology) -> PolicyDecision:
        env = self.document.environments.get(action.env)
        if env is None:
            return PolicyDecision(allowed=False, reasons=[f"no policy for environment {action.env!r}"])
        info = topology.get(action.service)
        if info is None:
            return PolicyDecision(allowed=False, reasons=[f"unknown service {action.service!r}"])
        reasons: list[str] = []
        if info.tier in env.deny_tiers:
            reasons.append(f"tier {info.tier!r} is never remediated automatically in {action.env}")
        if action.service in env.deny_services:
            reasons.append(f"service {action.service!r} is on the deny list in {action.env}")
        rule = env.rule_for(action.service)
        if action.kind not in rule.actions:
            reasons.append(f"{action.kind} is not an allowed action for {action.service} in {action.env}")
        if action.kind == "scale_replicas":
            target = action.replicas
            if target is None:
                reasons.append("scale_replicas requires a target replica count")
            else:
                current = max(1, info.replicas)
                if target > rule.max_replicas:
                    reasons.append(f"target {target} exceeds max_replicas {rule.max_replicas}")
                if target < env.min_replicas:
                    reasons.append(f"target {target} is below min_replicas {env.min_replicas}")
                if target > current * env.max_scale_factor or target < current / env.max_scale_factor:
                    reasons.append(f"change {current}->{target} exceeds max_scale_factor {env.max_scale_factor}")
        radius = blast_radius(action, topology, env)
        if radius.outage_risk == "high":
            reasons.append("blast radius check failed: " + "; ".join(radius.reasons))
        return PolicyDecision(allowed=not reasons, reasons=reasons or ["allowed by policy"],
                              blast_radius=radius)
