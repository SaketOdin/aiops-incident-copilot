"""FastAPI service: webhook intake, incident view, approvals, SSE stream, postmortems."""

from __future__ import annotations

import asyncio
import hmac
import json
import time
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from typing import Any
from urllib.parse import parse_qs

from fastapi import BackgroundTasks, Depends, FastAPI, HTTPException, Request
from fastapi.responses import PlainTextResponse, Response, StreamingResponse
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from pydantic import BaseModel, Field

from aic.adapters.sqlite_store import verify_chain
from aic.config import Settings
from aic.container import Container, build_container
from aic.domain import TERMINAL_INVESTIGATION
from aic.observability import APPROVAL_DECISIONS, HTTP_LATENCY, HTTP_REQUESTS, configure_logging
from aic.postmortem import render_postmortem
from aic.safety.approvals import ApprovalError, slack_approval_message, verify_slack_signature
from aic.service import AlertmanagerPayload


class Decision(BaseModel):
    approver: str = Field(min_length=1, max_length=100)
    comment: str | None = Field(default=None, max_length=1000)


def create_app(settings: Settings | None = None, container: Container | None = None) -> FastAPI:
    settings = settings or Settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        configure_logging(settings.env)
        app.state.container = container or build_container(settings)
        yield
        if container is None:
            app.state.container.close()

    app = FastAPI(title="aiops-incident-copilot", version="0.1.0", lifespan=lifespan)

    @app.middleware("http")
    async def metrics_mw(request: Request, call_next: Callable[[Request], Any]) -> Response:
        start = time.perf_counter()
        response: Response = await call_next(request)
        route = request.scope.get("route")
        path = getattr(route, "path", "unmatched")
        HTTP_REQUESTS.labels(path, request.method, str(response.status_code)).inc()
        HTTP_LATENCY.labels(path).observe(time.perf_counter() - start)
        return response

    def c(request: Request) -> Container:
        cont: Container = request.app.state.container
        return cont

    def require_token(request: Request) -> None:
        if not settings.api_token:
            return
        header = request.headers.get("authorization", "")
        if not hmac.compare_digest(header.encode(), f"Bearer {settings.api_token}".encode()):
            raise HTTPException(401, "missing or invalid bearer token")

    approvers = settings.approvers_by_token()

    def require_approver(request: Request, d: Decision) -> Decision:
        """Tie the decision to an authenticated person where personal tokens are configured."""
        if not approvers:
            if settings.env == "prod":
                raise HTTPException(403, "API approvals are disabled in prod: AIC_APPROVER_TOKENS is not set")
            require_token(request)
            return d
        header = request.headers.get("authorization", "").encode()
        for token, name in approvers.items():
            if hmac.compare_digest(header, f"Bearer {token}".encode()):
                if d.approver != name:
                    raise HTTPException(403, f"this token belongs to {name!r}, not {d.approver!r}")
                return d
        raise HTTPException(401, "missing or invalid approver token")

    def run_investigation(cont: Container, incident_id: str) -> None:
        cont.incidents.investigate(incident_id)

    # ------------------------------------------------------------ ops
    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/metrics")
    def metrics() -> Response:
        return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)

    # ------------------------------------------------------------ intake
    @app.post("/webhooks/alertmanager", status_code=202, dependencies=[Depends(require_token)])
    def alertmanager(payload: AlertmanagerPayload, background: BackgroundTasks,
                     request: Request) -> dict[str, Any]:
        cont = c(request)
        incident, start = cont.incidents.ingest(payload)
        if incident is None:
            return {"incident_id": None, "investigating": False, "detail": "no firing alerts"}
        if start:
            background.add_task(run_investigation, cont, incident.id)
        return {"incident_id": incident.id, "investigating": start, "status": incident.status.value}

    @app.get("/scenarios")
    def scenarios(request: Request) -> list[dict[str, Any]]:
        return [{"id": s.id, "title": s.title, "env": s.env, "tags": s.tags} for s in c(request).library.all()]

    @app.post("/scenarios/{scenario_id}/replay", status_code=202, dependencies=[Depends(require_token)])
    def replay(scenario_id: str, background: BackgroundTasks, request: Request) -> dict[str, Any]:
        cont = c(request)
        if scenario_id not in cont.library.ids():
            raise HTTPException(404, f"unknown scenario {scenario_id}")
        tel = cont.envs.telemetry(scenario_id)
        incident = cont.incidents.open_incident(tel.alerts, f"replay:{scenario_id}:{time.time_ns()}")
        background.add_task(run_investigation, cont, incident.id)
        return {"incident_id": incident.id, "investigating": True}

    # ------------------------------------------------------------ incident view
    @app.get("/incidents")
    def list_incidents(request: Request, limit: int = 50) -> list[dict[str, Any]]:
        return [{"id": i.id, "title": i.title, "status": i.status.value, "env": i.env, "service": i.service,
                 "created_at": i.created_at.isoformat()} for i in c(request).store.list_incidents(min(limit, 200))]

    def _incident(cont: Container, incident_id: str) -> Any:
        inc = cont.store.get_incident(incident_id)
        if inc is None:
            raise HTTPException(404, f"incident {incident_id} not found")
        return inc

    @app.get("/incidents/{incident_id}")
    def get_incident(incident_id: str, request: Request) -> dict[str, Any]:
        cont = c(request)
        inc = _incident(cont, incident_id)
        return {**inc.model_dump(mode="json", exclude={"events"}),
                "actions": [a.model_dump(mode="json") for a in cont.store.list_actions(incident_id)]}

    @app.get("/incidents/{incident_id}/audit")
    def audit(incident_id: str, request: Request) -> dict[str, Any]:
        cont = c(request)
        _incident(cont, incident_id)
        entries = cont.store.audit_entries(incident_id)
        return {"verified": verify_chain(entries), "entries": entries}

    @app.get("/incidents/{incident_id}/postmortem", response_class=PlainTextResponse)
    def postmortem(incident_id: str, request: Request) -> PlainTextResponse:
        cont = c(request)
        inc = _incident(cont, incident_id)
        text = render_postmortem(inc, cont.store.list_actions(incident_id), cont.store.audit_entries(incident_id))
        return PlainTextResponse(text, media_type="text/markdown")

    @app.get("/incidents/{incident_id}/events")
    async def events(incident_id: str, request: Request, since: int = 0, timeout_s: float = 120.0) -> StreamingResponse:
        cont = c(request)
        _incident(cont, incident_id)

        async def stream() -> AsyncIterator[str]:
            cursor = since
            deadline = time.monotonic() + min(timeout_s, 600.0)
            while time.monotonic() < deadline:
                batch = await asyncio.to_thread(cont.store.events_since, incident_id, cursor)
                for ev in batch:
                    cursor = ev.seq
                    yield f"id: {ev.seq}\nevent: {ev.kind}\ndata: {ev.model_dump_json()}\n\n"
                inc = await asyncio.to_thread(cont.store.get_incident, incident_id)
                if not batch and inc is not None and inc.status in TERMINAL_INVESTIGATION:
                    yield f"event: end\ndata: {json.dumps({'status': inc.status.value})}\n\n"
                    return
                if await request.is_disconnected():
                    return
                await asyncio.sleep(0.2)
            yield "event: timeout\ndata: {}\n\n"

        return StreamingResponse(stream(), media_type="text/event-stream",
                                 headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})

    # ------------------------------------------------------------ approvals
    def _decide(cont: Container, incident_id: str, action_id: str, approve: bool, d: Decision) -> dict[str, Any]:
        req = cont.store.get_action(action_id)
        if req is None or req.incident_id != incident_id:
            raise HTTPException(404, f"action {action_id} not found on incident {incident_id}")
        try:
            out = (cont.approvals.approve(action_id, d.approver, d.comment) if approve
                   else cont.approvals.reject(action_id, d.approver, d.comment))
        except ApprovalError as exc:
            APPROVAL_DECISIONS.labels("error").inc()
            raise HTTPException(exc.status_code, str(exc)) from exc
        APPROVAL_DECISIONS.labels("approved" if approve else "rejected").inc()
        return out.model_dump(mode="json")

    @app.post("/incidents/{incident_id}/actions/{action_id}/approve")
    def approve(incident_id: str, action_id: str, request: Request,
                d: Decision = Depends(require_approver)) -> dict[str, Any]:  # noqa: B008
        return _decide(c(request), incident_id, action_id, True, d)

    @app.post("/incidents/{incident_id}/actions/{action_id}/reject")
    def reject(incident_id: str, action_id: str, request: Request,
               d: Decision = Depends(require_approver)) -> dict[str, Any]:  # noqa: B008
        return _decide(c(request), incident_id, action_id, False, d)

    @app.get("/incidents/{incident_id}/actions/{action_id}/slack")
    def slack_message(incident_id: str, action_id: str, request: Request) -> dict[str, Any]:
        cont = c(request)
        inc = _incident(cont, incident_id)
        req = cont.store.get_action(action_id)
        if req is None or req.incident_id != incident_id:
            raise HTTPException(404, "action not found")
        return slack_approval_message(req, inc, str(request.base_url).rstrip("/"))

    @app.post("/slack/interactions")
    async def slack_interactions(request: Request) -> dict[str, Any]:
        """Slack interactivity endpoint (block_actions). Disabled unless a signing secret is set."""
        if not settings.slack_signing_secret:
            raise HTTPException(403, "slack interactions disabled: AIC_SLACK_SIGNING_SECRET is not set")
        body = await request.body()
        if not verify_slack_signature(settings.slack_signing_secret,
                                      request.headers.get("x-slack-request-timestamp", ""), body,
                                      request.headers.get("x-slack-signature", "")):
            raise HTTPException(401, "invalid slack signature")
        try:
            payload = json.loads(parse_qs(body.decode())["payload"][0])
            action = payload["actions"][0]
            approver = payload["user"].get("username") or payload["user"]["id"]
        except (KeyError, IndexError, ValueError) as exc:
            raise HTTPException(400, "malformed slack payload") from exc
        cont = c(request)
        req = cont.store.get_action(action["value"])
        if req is None:
            raise HTTPException(404, "unknown action")
        decision = Decision(approver=approver, comment="via slack")
        result = await asyncio.to_thread(_decide, cont, req.incident_id, req.id,
                                         action["action_id"] == "aic_approve", decision)
        inc = cont.store.get_incident(req.incident_id)
        updated = cont.store.get_action(req.id)
        assert inc is not None and updated is not None
        return {"replace_original": True, **slack_approval_message(updated, inc), "result": result["status"]}

    return app


__all__ = ["create_app"]
