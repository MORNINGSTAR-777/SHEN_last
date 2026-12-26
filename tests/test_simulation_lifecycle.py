"""End-to-end integration tests for the streamlined SHEN simulation lifecycle and API contracts."""
from __future__ import annotations
import asyncio
import time
import pytest
from fastapi.testclient import TestClient

from backend.main import app
from database.db import init_db, get_stats, get_threat_intel_overview, get_incident_investigation_detail
from simulation.orchestrator import orchestrator


@pytest.fixture(scope="module", autouse=True)
def setup_db():
    init_db()


def test_health_and_core_endpoints():
    client = TestClient(app)
    assert client.get("/health").status_code == 200
    assert client.get("/api/stats").status_code == 200
    tenants = client.get("/api/tenants").json()
    assert len(tenants) == 3
    assert {t["tenant_id"] for t in tenants} == {"T001", "T002", "T003"}

    assert client.get("/api/detection/model-status").status_code == 200
    assert client.get("/api/detection/metrics").status_code == 200
    assert client.get("/api/federated/status").status_code == 200
    assert client.get("/api/analytics/charts").status_code == 200
    assert client.get("/api/simulation/timeline").status_code == 200
    assert client.get("/api/simulation/report").status_code == 200


def test_response_action_404_on_missing_id():
    client = TestClient(app)
    resp = client.post("/api/security/actions/999999/approve", json={"user": "tester@shen.cloud"})
    assert resp.status_code == 404
    resp_rej = client.post("/api/security/actions/999999/reject", json={"user": "tester@shen.cloud"})
    assert resp_rej.status_code == 404


def test_chat_endpoint_validation_and_grounded_response():
    client = TestClient(app)
    assert client.post("/api/chat", json={"query": ""}).status_code == 422
    res = client.post("/api/chat", json={"query": "Summarize the current simulation."})
    assert res.status_code == 200
    body = res.json()
    assert "answer" in body and len(body["answer"]) > 10


def test_simulation_lifecycle_full():
    """Tests start -> generate -> pause -> resume -> speed -> stop -> reset -> fresh session."""
    async def _run():
        # Clean slate
        await orchestrator.reset()
        st = await orchestrator.start(mode="attack_simulation", speed=4.0, max_events=12, federated_interval=6)
        assert st["session_id"] is not None
        assert st["status"] == "running"

        # Wait for several events to process
        deadline = time.time() + 10.0
        while orchestrator._task and not orchestrator._task.done() and time.time() < deadline:
            if get_stats()["total_events"] >= 3:
                break
            await asyncio.sleep(0.1)

        mid_events = get_stats()["total_events"]
        assert mid_events >= 1, "Expected events to be generated quickly"

        # Pause
        paused = await orchestrator.pause()
        assert paused["status"] == "paused"
        await asyncio.sleep(0.4)
        after_pause = get_stats()["total_events"]

        # Change speed while paused
        sped = await orchestrator.set_speed(4.0)
        assert sped["speed"] == 4.0

        # Resume and let finish
        resumed = await orchestrator.resume()
        assert resumed["status"] == "running"

        deadline = time.time() + 20.0
        while orchestrator._task and not orchestrator._task.done() and time.time() < deadline:
            await asyncio.sleep(0.15)

        final_state = await orchestrator.stop()
        assert final_state["status"] == "completed"
        assert final_state["total_events"] >= after_pause

        # Verify tenant counters in DB actually incremented (regression test for old bug!)
        stats = get_stats()
        tenant_sum = sum(t["requests_processed"] for t in stats["tenants"])
        assert tenant_sum == stats["total_events"], "DB tenant counters must match total_events"

        # Verify report accuracy
        report = orchestrator.generate_report()
        assert report["total_events"] == stats["total_events"]
        assert report["normal_events"] + report["suspicious_events"] == report["total_events"]
        assert "security_assessment" in report

        # Verify threat intel overview does NOT count UNMAPPED as mapped
        ti_ov = get_threat_intel_overview()
        assert ti_ov["mapped_events"] + ti_ov["unmapped_events"] == stats["total_events"]

        # Verify cross-cloud incident investigation shape if any incident formed
        if stats["total_incidents"] > 0:
            from database.db import get_incidents
            inc = get_incidents(limit=1)[0]
            detail = get_incident_investigation_detail(inc["incident_id"])
            assert detail is not None
            assert "att_ck_mappings" in detail
            assert "is_cross_cloud" in detail
            assert "total_correlated_events" in detail

        # Reset & verify no state leaks
        reset_state = await orchestrator.reset()
        assert reset_state["status"] == "idle"
        assert reset_state["total_events"] == 0
        post_reset_stats = get_stats()
        assert post_reset_stats["total_events"] == 0
        assert sum(t["requests_processed"] for t in post_reset_stats["tenants"]) == 0

    asyncio.run(_run())


def test_websocket_initial_state():
    client = TestClient(app)
    with client.websocket_connect("/ws/simulation") as ws:
        msg = ws.receive_json()
        assert msg["event_type"] == "initial_state"
        assert "state" in msg["data"]
        assert "stats" in msg["data"]
        ws.send_json({"action": "ping"})
        pong = ws.receive_json()
        assert pong["event_type"] == "pong"
