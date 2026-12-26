"""Tests for SHEN Normal Ops vs Attack Campaign scenario selection and propagation."""
from __future__ import annotations

import asyncio
import time
import pytest
from fastapi.testclient import TestClient

from backend.main import app
from database.db import init_db, get_events, get_stats
from simulation.event_generator import ATTACK_TEMPLATES, generate_event
from simulation.orchestrator import orchestrator
from simulation.scenario_engine import scenario_engine


ATTACK_RULES = {tpl["rule"] for tpl in ATTACK_TEMPLATES}


@pytest.fixture(scope="module", autouse=True)
def setup_db():
    init_db()


def test_normal_ops_never_injects_attack_templates():
    """TEST A (generator): Normal Ops produces strictly benign tenant workloads across T001-T003."""
    scenario_engine.reset()
    tenants_seen = set()
    for _ in range(60):
        ev = scenario_engine.next_event("normal_operations")
        tenants_seen.add(ev["tenant_id"])
        assert ev["ground_truth"] == 0, f"Unexpected attack ground truth in Normal Ops: {ev}"
        assert ev["rule"] not in ATTACK_RULES, f"Attack template leaked into Normal Ops: {ev['rule']}"
        assert ev["privilege_indicator"] is False
    assert tenants_seen == {"T001", "T002", "T003"}


def test_default_scenario_is_normal_ops():
    """Default API request schema initializes Normal Ops when mode is omitted."""
    from simulation.schemas import SimulationStartRequest

    req = SimulationStartRequest()
    assert req.mode == "normal_operations"


def test_attack_campaign_preserves_attack_generation():
    """TEST B (generator): Attack Campaign continues emitting attack templates and coordinated steps."""
    scenario_engine.reset()
    events = [scenario_engine.next_event("attack_simulation") for _ in range(18)]
    attack_events = [e for e in events if e["ground_truth"] == 1]
    assert len(attack_events) >= 6
    assert any(e["rule"] in ATTACK_RULES for e in attack_events)


def test_scenario_lifecycle_switch_and_websocket_consistency():
    """TESTS A, B, C, D, E: Full Normal Ops -> reset -> Attack Campaign -> reset -> Normal Ops."""
    async def _run():
        # TEST A: Normal Ops full run
        await orchestrator.reset()
        st = await orchestrator.start(mode="normal_operations", speed=4.0, max_events=9, federated_interval=9)
        assert st["mode"] == "normal_operations"
        assert st["scenario_label"] == "NORMAL OPS"

        deadline = time.time() + 15.0
        while orchestrator._task and not orchestrator._task.done() and time.time() < deadline:
            await asyncio.sleep(0.1)

        await orchestrator.stop()
        events_normal = get_events(limit=20)
        assert len(events_normal) == 9
        assert all(e["ground_truth"] == 0 for e in events_normal)
        assert all(e["rule"] not in ATTACK_RULES for e in events_normal)
        assert {e["tenant_id"] for e in events_normal} == {"T001", "T002", "T003"}
        rep_normal = orchestrator.generate_report()
        assert rep_normal["mode"] == "normal_operations"
        assert rep_normal["scenario_label"] == "NORMAL OPS"
        assert rep_normal["total_events"] == 9

        # TEST C: Reset -> switch to Attack Campaign
        await orchestrator.reset()
        st_atk = await orchestrator.start(mode="attack_simulation", speed=4.0, max_events=9, federated_interval=9)
        assert st_atk["mode"] == "attack_simulation"
        assert st_atk["scenario_label"] == "ATTACK CAMPAIGN"

        deadline = time.time() + 15.0
        while orchestrator._task and not orchestrator._task.done() and time.time() < deadline:
            await asyncio.sleep(0.1)

        await orchestrator.stop()
        events_atk = get_events(limit=20)
        assert len(events_atk) == 9
        assert any(e["ground_truth"] == 1 for e in events_atk)
        assert any(e["rule"] in ATTACK_RULES for e in events_atk)
        rep_atk = orchestrator.generate_report()
        assert rep_atk["mode"] == "attack_simulation"
        assert rep_atk["scenario_label"] == "ATTACK CAMPAIGN"

        # TEST D: Reverse switch Attack Campaign -> reset -> Normal Ops (no leaked templates!)
        await orchestrator.reset()
        st_rev = await orchestrator.start(mode="normal_operations", speed=4.0, max_events=9, federated_interval=9)
        assert st_rev["mode"] == "normal_operations"
        assert st_rev["scenario_label"] == "NORMAL OPS"

        deadline = time.time() + 15.0
        while orchestrator._task and not orchestrator._task.done() and time.time() < deadline:
            await asyncio.sleep(0.1)

        await orchestrator.stop()
        events_rev = get_events(limit=20)
        assert len(events_rev) == 9
        assert all(e["ground_truth"] == 0 for e in events_rev)
        assert all(e["rule"] not in ATTACK_RULES for e in events_rev)
        assert {e["tenant_id"] for e in events_rev} == {"T001", "T002", "T003"}
        rep_rev = orchestrator.generate_report()
        assert rep_rev["mode"] == "normal_operations"
        assert rep_rev["scenario_label"] == "NORMAL OPS"

        # Leave clean idle state
        await orchestrator.reset()
        assert get_stats()["total_events"] == 0

    asyncio.run(_run())


def test_websocket_initial_state_includes_scenario_label():
    """TEST E: WebSocket initial_state reports mode and scenario_label accurately."""
    client = TestClient(app)
    with client.websocket_connect("/ws/simulation") as ws:
        msg = ws.receive_json()
        assert msg["event_type"] == "initial_state"
        st = msg["data"]["state"]
        assert st["mode"] in ("normal_operations", "attack_simulation")
        assert st["scenario_label"] in ("NORMAL OPS", "ATTACK CAMPAIGN")
