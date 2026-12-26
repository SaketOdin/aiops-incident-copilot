from __future__ import annotations

import hashlib
import hmac
import json
import time
from collections.abc import Iterator
from urllib.parse import urlencode

import pytest
from fastapi.testclient import TestClient

from aic.api import create_app
from aic.config import Settings
from aic.container import Container, build_container
from aic.service import alertmanager_payload

TOKEN = "t-" + "x" * 12  # built at runtime; test-only
SECRET = "s-" + "y" * 12


@pytest.fixture
def api() -> Iterator[tuple[TestClient, Container]]:
    settings = Settings(database_path=":memory:", api_token=TOKEN, slack_signing_secret=SECRET,
                        _env_file=None)  # type: ignore[call-arg]
    c = build_container(settings)
    with TestClient(create_app(settings, c)) as client:
        yield client, c
    c.close()


AUTH = {"Authorization": f"Bearer {TOKEN}"}


def _webhook(client: TestClient, c: Container, scenario: str, group: str = "g1") -> dict:
    tel = c.envs.telemetry(scenario)
    r = client.post("/webhooks/alertmanager", json=alertmanager_payload(tel.alerts, group), headers=AUTH)
    assert r.status_code == 202, r.text
    return r.json()


def test_health_and_metrics(api) -> None:
    client, _ = api
    assert client.get("/healthz").json() == {"status": "ok"}
    assert "aic_" in client.get("/metrics").text


def test_webhook_requires_token(api) -> None:
    client, c = api
    tel = c.envs.telemetry("bad-deploy-5xx")
    r = client.post("/webhooks/alertmanager", json=alertmanager_payload(tel.alerts, "g"))
    assert r.status_code == 401


def test_full_flow_webhook_investigate_approve(api) -> None:
    client, c = api
    body = _webhook(client, c, "bad-deploy-5xx")
    assert body["investigating"] is True
    inc_id = body["incident_id"]
    inc = client.get(f"/incidents/{inc_id}").json()  # TestClient runs background tasks before returning
    assert inc["status"] == "awaiting_approval"
    assert inc["findings"]["hypotheses"][0]["service"] == "checkout"
    (action,) = inc["actions"]
    assert action["status"] == "pending"

    slack = client.get(f"/incidents/{inc_id}/actions/{action['id']}/slack").json()
    assert any(b["type"] == "actions" for b in slack["blocks"])

    r = client.post(f"/incidents/{inc_id}/actions/{action['id']}/approve", json={"approver": "intruder"},
                    headers=AUTH)
    assert r.status_code == 403
    r = client.post(f"/incidents/{inc_id}/actions/{action['id']}/approve", json={"approver": "oncall-sre"},
                    headers=AUTH)
    assert r.status_code == 200 and r.json()["status"] == "executed"
    r = client.post(f"/incidents/{inc_id}/actions/{action['id']}/reject", json={"approver": "oncall-sre"},
                    headers=AUTH)
    assert r.status_code == 409

    audit = client.get(f"/incidents/{inc_id}/audit").json()
    assert audit["verified"] is True and len(audit["entries"]) > 10
    pm = client.get(f"/incidents/{inc_id}/postmortem")
    assert pm.headers["content-type"].startswith("text/markdown") and "## Root cause" in pm.text
    assert client.get("/incidents").json()[0]["status"] == "mitigated"


def test_duplicate_group_merges_instead_of_reinvestigating(api) -> None:
    client, c = api
    first = _webhook(client, c, "upstream-latency", "grp")
    second = _webhook(client, c, "upstream-latency", "grp")
    assert second["incident_id"] == first["incident_id"] and second["investigating"] is False


def test_sse_stream_replays_steps(api) -> None:
    client, c = api
    inc_id = _webhook(client, c, "disk-full")["incident_id"]
    with client.stream("GET", f"/incidents/{inc_id}/events?timeout_s=5") as r:
        text = "".join(r.iter_text())
    kinds = [line.split(": ", 1)[1] for line in text.splitlines() if line.startswith("event: ")]
    assert kinds[0] == "status" and "tool_result" in kinds and "hypotheses" in kinds and kinds[-1] == "end"


def _slack_post(client: TestClient, payload: dict, secret: str = SECRET):
    body = urlencode({"payload": json.dumps(payload)}).encode()
    ts = str(int(time.time()))
    sig = "v0=" + hmac.new(secret.encode(), b"v0:" + ts.encode() + b":" + body, hashlib.sha256).hexdigest()
    return client.post("/slack/interactions", content=body, headers={
        "x-slack-request-timestamp": ts, "x-slack-signature": sig,
        "content-type": "application/x-www-form-urlencoded"})


def test_slack_interaction_approves(api) -> None:
    client, c = api
    inc_id = _webhook(client, c, "crashloop-missing-secret")["incident_id"]
    (action,) = c.store.list_actions(inc_id)
    payload = {"type": "block_actions", "user": {"id": "U1", "username": "sre-lead"},
               "actions": [{"action_id": "aic_approve", "value": action.id}]}
    assert _slack_post(client, payload, secret="wrong").status_code == 401
    r = _slack_post(client, payload)
    assert r.status_code == 200, r.text
    assert r.json()["result"] == "executed"
    assert c.store.get_action(action.id).decided_by == "sre-lead"


def test_replay_endpoint_and_404s(api) -> None:
    client, _ = api
    assert len(client.get("/scenarios").json()) >= 15
    assert client.post("/scenarios/nope/replay", headers=AUTH).status_code == 404
    r = client.post("/scenarios/traffic-spike/replay", headers=AUTH)
    assert r.status_code == 202
    assert client.get(f"/incidents/{r.json()['incident_id']}").json()["status"] == "awaiting_approval"
    assert client.get("/incidents/missing").status_code == 404


def test_prod_refuses_to_start_without_a_token() -> None:
    with pytest.raises(ValueError, match="AIC_API_TOKEN"):
        Settings(env="prod", _env_file=None)  # type: ignore[call-arg]
    with pytest.raises(ValueError, match="AIC_APPROVER_TOKENS"):
        Settings(approver_tokens="sre-lead", _env_file=None)  # type: ignore[call-arg]


def _approval_client(approver_tokens: str) -> tuple[TestClient, Container]:
    settings = Settings(env="prod", database_path=":memory:", api_token=TOKEN, approver_tokens=approver_tokens,
                        _env_file=None)  # type: ignore[call-arg]
    c = build_container(settings)
    return TestClient(create_app(settings, c)), c


def test_approver_name_comes_from_the_token() -> None:
    client, c = _approval_client("sre-lead:lead-tok, oncall-sre:oncall-tok")
    with client:
        inc = _webhook(client, c, "bad-deploy-5xx")["incident_id"]
        (action,) = c.store.list_actions(inc)
        url = f"/incidents/{inc}/actions/{action.id}/approve"

        def approve(name: str, token: str | None) -> int:
            headers = {"Authorization": f"Bearer {token}"} if token else {}
            return client.post(url, json={"approver": name}, headers=headers).status_code

        assert approve("sre-lead", None) == 401
        assert approve("sre-lead", TOKEN) == 401  # the shared service token is not a person
        assert approve("sre-lead", "oncall-tok") == 403
        (action,) = c.store.list_actions(inc)
        assert action.status.value == "pending"
        assert approve("sre-lead", "lead-tok") == 200
        (action,) = c.store.list_actions(inc)
        assert action.decided_by == "sre-lead"
    c.close()


def test_prod_api_approvals_are_off_without_approver_tokens() -> None:
    client, c = _approval_client("")
    with client:
        inc = _webhook(client, c, "bad-deploy-5xx")["incident_id"]
        (action,) = c.store.list_actions(inc)
        r = client.post(f"/incidents/{inc}/actions/{action.id}/approve", json={"approver": "sre-lead"}, headers=AUTH)
        assert r.status_code == 403 and "AIC_APPROVER_TOKENS" in r.text
    c.close()
