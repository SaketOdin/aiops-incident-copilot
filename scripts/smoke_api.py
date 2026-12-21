"""End-to-end smoke test against a running service (used in CI against the Docker image).

Posts an Alertmanager webhook for a replay scenario, waits for the investigation, approves the
proposed action (dry run), and checks the audit chain and postmortem.

Usage: python scripts/smoke_api.py http://localhost:8000 [scenario-id]
"""

from __future__ import annotations

import sys
import time

import httpx

from aic.config import Settings
from aic.container import build_container
from aic.service import alertmanager_payload


def main() -> int:
    base = sys.argv[1].rstrip("/")
    scenario = sys.argv[2] if len(sys.argv) > 2 else "bad-deploy-5xx"
    c = build_container(Settings(database_path=":memory:"))
    alerts = c.envs.telemetry(scenario).alerts
    c.close()
    with httpx.Client(base_url=base, timeout=10) as client:
        for _ in range(50):
            try:
                if client.get("/healthz").status_code == 200:
                    break
            except httpx.TransportError:
                pass
            time.sleep(0.5)
        r = client.post("/webhooks/alertmanager", json=alertmanager_payload(alerts, f"smoke:{time.time_ns()}"))
        r.raise_for_status()
        inc_id = r.json()["incident_id"]
        inc: dict = {}
        for _ in range(100):
            inc = client.get(f"/incidents/{inc_id}").json()
            if inc["status"] not in ("open", "investigating"):
                break
            time.sleep(0.2)
        print("status:", inc["status"], "top:", inc["findings"]["hypotheses"][0]["category"],
              inc["findings"]["hypotheses"][0]["service"])
        for a in inc["actions"]:
            if a["status"] == "pending":
                d = client.post(f"/incidents/{inc_id}/actions/{a['id']}/approve", json={"approver": "oncall-sre"})
                d.raise_for_status()
                print("approved:", d.json()["status"], d.json()["execution"]["command"])
        audit = client.get(f"/incidents/{inc_id}/audit").json()
        assert audit["verified"], "audit chain broken"
        pm = client.get(f"/incidents/{inc_id}/postmortem").text
        assert "## Root cause" in pm
        print(f"audit entries: {len(audit['entries'])} (chain verified); postmortem {len(pm)} chars")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
