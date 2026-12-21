from __future__ import annotations

from aic.adapters.replay import ScenarioEnvironmentFactory, normalise
from aic.container import Container
from aic.domain import ROOT_CAUSE_CATEGORIES
from aic.scenarios.generate import generate


def test_library_has_expected_scenarios(container: Container) -> None:
    ids = container.library.ids()
    assert 15 <= len(ids) <= 20
    assert len(set(ids)) == len(ids)
    names = {s.name for s in container.library.topology}
    for sc in container.library.all():
        assert sc.ground_truth.root_cause.category in ROOT_CAUSE_CATEGORIES
        assert sc.alerts, sc.id
        for a in sc.alerts:
            assert a.service in names, (sc.id, a.service)
        rem = sc.ground_truth.remediation
        assert (rem.action == "none") == (rem.service is None), sc.id


def test_generation_is_deterministic(container: Container) -> None:
    sc = container.library.get("bad-deploy-5xx")
    a = generate(sc, container.library.topology)
    b = generate(sc, container.library.topology)
    assert a.metrics == b.metrics
    assert [line.message for line in a.logs] == [line.message for line in b.logs]
    other = generate(sc.model_copy(update={"seed": sc.seed + 1}), container.library.topology)
    assert other.metrics != a.metrics  # noise depends on the seed


def test_replay_ports_serve_the_signal(container: Container) -> None:
    factory: ScenarioEnvironmentFactory = container.envs
    tel = factory.telemetry("bad-deploy-5xx")
    env, sid = factory.for_alerts(tel.alerts)
    assert sid == "bad-deploy-5xx"
    logs = env.logs.query("checkout", "NullPointer", "error", 30)
    assert logs.total_matches > 20
    assert len(logs.patterns) == 1  # request ids are normalised into one pattern
    m = env.metrics.query("checkout", "http_5xx_rate", 60)
    assert m.points[-1].value > 0.05 > m.points[0].value
    missing = env.metrics.query("checkout", "nope", 60)
    assert not missing.available and "http_5xx_rate" in missing.available_metrics
    deploys = env.deploys.recent(30, None)
    assert [d.service for d in deploys] == ["checkout"]
    assert env.topology.get("checkout").dependents == ["api-gateway"]  # type: ignore[union-attr]


def test_unknown_label_falls_back_to_default(container: Container) -> None:
    tel = container.envs.telemetry("disk-full")
    alerts = [a.model_copy(update={"labels": {}}) for a in tel.alerts]
    _, sid = container.envs.for_alerts(alerts)
    assert sid == container.settings.default_scenario


def test_normalise_groups_numbers_and_ids() -> None:
    assert normalise("took 1234ms req=deadbeef01") == normalise("took 99ms req=0123abcd99")
