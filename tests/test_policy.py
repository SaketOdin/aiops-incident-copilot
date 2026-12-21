from __future__ import annotations

from aic.adapters.replay import StaticTopology
from aic.container import Container
from aic.domain import RemediationAction


def topo(container: Container, **replicas: int) -> StaticTopology:
    services = [s.model_copy(deep=True) for s in container.library.topology]
    for s in services:
        if s.name in replicas:
            s.replicas = replicas[s.name]
    return StaticTopology(services)


def act(kind: str, service: str, env: str = "prod", **kw: object) -> RemediationAction:
    return RemediationAction(kind=kind, service=service, env=env, **kw)  # type: ignore[arg-type]


def test_allowed_rollback(container: Container) -> None:
    d = container.policy.evaluate(act("rollback_release", "checkout"), topo(container))
    assert d.allowed and d.blast_radius is not None
    assert d.blast_radius.affected_services == ["checkout", "api-gateway"]
    assert d.blast_radius.outage_risk == "medium"


def test_datastores_platform_and_external_are_denied(container: Container) -> None:
    t = topo(container)
    for svc in ("postgres", "coredns", "psp-external"):
        d = container.policy.evaluate(act("restart_deployment", svc), t)
        assert not d.allowed and any("never remediated" in r for r in d.reasons), svc


def test_action_not_in_service_allowlist(container: Container) -> None:
    d = container.policy.evaluate(act("rollback_release", "ledger"), topo(container))
    assert not d.allowed
    d = container.policy.evaluate(act("scale_replicas", "orders", replicas=4), topo(container))
    assert not d.allowed  # default prod rule has no scale_replicas


def test_scale_bounds(container: Container) -> None:
    t = topo(container)
    assert container.policy.evaluate(act("scale_replicas", "search", replicas=6), t).allowed
    too_big = container.policy.evaluate(act("scale_replicas", "search", replicas=11), t)
    assert not too_big.allowed and any("max_replicas" in r for r in too_big.reasons)
    jump = container.policy.evaluate(act("scale_replicas", "checkout", replicas=12), t)
    assert any("max_scale_factor" in r for r in jump.reasons)
    down = container.policy.evaluate(act("scale_replicas", "search", replicas=1), t)
    assert any("min_replicas" in r for r in down.reasons)


def test_single_replica_restart_fails_blast_radius(container: Container) -> None:
    d = container.policy.evaluate(act("restart_deployment", "inventory"), topo(container, inventory=1))
    assert not d.allowed
    assert d.blast_radius is not None and d.blast_radius.outage_risk == "high"


def test_staging_is_more_permissive_and_unknown_env_denied(container: Container) -> None:
    t = topo(container, inventory=1)
    assert container.policy.evaluate(act("restart_deployment", "inventory", env="staging"), t).allowed
    assert not container.policy.evaluate(act("restart_deployment", "inventory", env="dev"), t).allowed
    assert not container.policy.evaluate(act("restart_deployment", "nope"), t).allowed
