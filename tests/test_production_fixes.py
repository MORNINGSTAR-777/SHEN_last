"""Regression tests for SHEN production fixes:
1. Foreign-key-safe atomic reset_simulation_state() (child-before-parent deletion).
2. WebSocket /ws/simulation route and Origin validation.
"""
from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

import backend.main as backend_main
import database.db as db_mod


def _make_fk_enforced_connection(db_path: Path):
    """Return a context manager yielding a UnifiedConnection with PRAGMA foreign_keys=ON."""
    @contextmanager
    def _connect():
        raw = sqlite3.connect(str(db_path), timeout=30.0, check_same_thread=False)
        raw.row_factory = sqlite3.Row
        raw.execute("PRAGMA foreign_keys=ON")
        uconn = db_mod.UnifiedConnection(raw_conn=raw, is_postgres=False)
        try:
            yield uconn
        except Exception:
            uconn.rollback()
            raise
        else:
            uconn.commit()
        finally:
            uconn.close()
    return _connect


@pytest.fixture()
def fk_db(tmp_path: Path):
    db_path = tmp_path / "test_fk_shen.db"
    fk_conn_factory = _make_fk_enforced_connection(db_path)
    with patch.object(db_mod, "get_connection", side_effect=lambda: fk_conn_factory().__enter__()):
        # Use the real context manager object instead
        pass

    class _Managed:
        def __call__(self):
            return fk_conn_factory()

    with patch.object(db_mod, "get_connection", _Managed()):
        db_mod.init_db()
        yield db_path, fk_conn_factory


def test_reset_simulation_state_respects_foreign_keys_and_preserves_reference_data(fk_db):
    _, fk_conn_factory = fk_db

    # Seed events (with and without MITRE mappings), alerts with response_actions,
    # incidents, attack graph nodes/edges, simulation session, and persistent tables.
    ev_plain = db_mod.record_event("T001", "2026-12-26T00:00:00Z", "Normal HTTP", "INFO", is_suspicious=False)
    ev_mapped_1 = db_mod.record_event("T001", "2026-12-26T00:00:01Z", "Privilege Escalation", "CRITICAL", is_suspicious=True)
    ev_mapped_2 = db_mod.record_event("T002", "2026-12-26T00:00:02Z", "Suspicious Shell", "WARNING", is_suspicious=True)

    db_mod.record_technique_mapping(ev_mapped_1, "T1068", "Exploitation for Privilege Escalation", "Privilege Escalation", 0.92, "rationale", "ev", "T001")
    db_mod.record_technique_mapping(ev_mapped_2, "T1059", "Command and Scripting Interpreter", "Execution", 0.85, "rationale", "ev", "T002")

    alert_id = db_mod.create_alert("T001", "priv_esc", 90.0, "high", 0.92, 80.0, {"event_id": ev_mapped_1})
    db_mod.record_response_action(alert_id, "T001", "quarantine_pod", status="pending", policy_yaml="kind: NetworkPolicy")
    db_mod.record_incident("Cross-cloud attack", "desc", "sig-1", "high", 88.0, ["T001", "T002"], [ev_mapped_1, ev_mapped_2])
    db_mod.save_graph_node("n1", "event", "Event 1", "T001", {"event_id": ev_mapped_1})
    db_mod.save_graph_node("n2", "event", "Event 2", "T002", {"event_id": ev_mapped_2})
    db_mod.save_graph_edge("e1", "n1", "n2", "correlated_with", 0.9, "same sig", [ev_mapped_1, ev_mapped_2])
    db_mod.save_simulation_session("sim-test-1", "attack_simulation", "completed", total_events=3, suspicious_events=2)
    db_mod.update_tenant_telemetry("T001", is_suspicious=True)

    # Persistent records that MUST survive reset
    db_mod.record_federated_round(1, 3, 0.25, 0.91, 0.90, notes="keep me")
    db_mod.save_model_checkpoint("threat_mlp", {"version": 1})

    # Verify reset succeeds with strict FK enforcement enabled
    db_mod.reset_simulation_state()
    # Repeated reset must also succeed cleanly
    db_mod.reset_simulation_state()

    with fk_conn_factory() as conn:
        cur = conn.cursor()
        for sim_table in (
            "event_technique_mappings",
            "response_actions",
            "attack_graph_edges",
            "attack_graph_nodes",
            "alerts",
            "events",
            "incidents",
            "simulation_sessions",
        ):
            cur.execute(f"SELECT COUNT(*) FROM {sim_table}")
            assert cur.fetchone()[0] == 0, f"{sim_table} should be empty after reset"

        # Persistent tables preserved
        cur.execute("SELECT COUNT(*) FROM tenants")
        assert cur.fetchone()[0] == 3
        cur.execute("SELECT SUM(requests_processed), SUM(normal_events), SUM(suspicious_events) FROM tenants")
        assert tuple(cur.fetchone()) == (0, 0, 0)
        cur.execute("SELECT COUNT(*) FROM threat_techniques")
        assert cur.fetchone()[0] > 0
        cur.execute("SELECT COUNT(*) FROM federated_rounds")
        assert cur.fetchone()[0] == 1
        cur.execute("SELECT COUNT(*) FROM model_checkpoints")
        assert cur.fetchone()[0] == 1

    assert ev_plain > 0


def test_reset_simulation_state_rolls_back_on_failure(fk_db):
    _, fk_conn_factory = fk_db
    ev_id = db_mod.record_event("T001", "2026-12-26T00:00:00Z", "Test", "INFO", is_suspicious=True)
    db_mod.record_technique_mapping(ev_id, "T1059", "Cmd", "Execution", 0.9, "r", "e", "T001")

    # Simulate a failure mid-reset right after deleting child records
    real_get_conn = db_mod.get_connection

    class _FailingCursor(db_mod.UnifiedCursor):
        def execute(self, sql, params=()):
            if "DELETE FROM events" in sql:
                raise RuntimeError("Simulated DB failure")
            return super().execute(sql, params)

    class _FailingConn(db_mod.UnifiedConnection):
        def cursor(self):
            return _FailingCursor(raw_cursor=self.raw_conn.cursor(), is_postgres=False)

    @contextmanager
    def _failing_factory():
        with real_get_conn() as c:
            yield _FailingConn(raw_conn=c.raw_conn, is_postgres=False)

    with patch.object(db_mod, "get_connection", side_effect=_failing_factory):
        with pytest.raises(RuntimeError, match="Simulated DB failure"):
            db_mod.reset_simulation_state()

    # Rollback must preserve both parent and child rows
    with fk_conn_factory() as conn:
        cur = conn.cursor()
        cur.execute("SELECT COUNT(*) FROM events")
        assert cur.fetchone()[0] == 1
        cur.execute("SELECT COUNT(*) FROM event_technique_mappings")
        assert cur.fetchone()[0] == 1


def test_websocket_origin_validation_and_routes(monkeypatch):
    monkeypatch.setattr(
        backend_main,
        "cors_origins",
        ["http://localhost:5173", "https://shen-demo.vercel.app"],
    )
    client = TestClient(backend_main.app)

    # 1. Valid Vercel origin connects to /ws/simulation
    with client.websocket_connect(
        "/ws/simulation",
        headers={"origin": "https://shen-demo.vercel.app"},
    ) as ws:
        initial = ws.receive_json()
        assert initial["event_type"] == "initial_state"
        ws.send_json({"action": "ping"})
        assert ws.receive_json()["event_type"] == "pong"

    # 2. Trailing slash / case difference is normalized and allowed
    with client.websocket_connect(
        "/ws/simulation",
        headers={"origin": "HTTPS://SHEN-DEMO.VERCEL.APP/"},
    ) as ws:
        assert ws.receive_json()["event_type"] == "initial_state"

    # 3. Missing Origin header (non-browser client) is allowed
    with client.websocket_connect("/ws/simulation") as ws:
        assert ws.receive_json()["event_type"] == "initial_state"

    # 4. Disallowed origin is rejected
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect(
            "/ws/simulation",
            headers={"origin": "https://evil.example.com"},
        ) as ws:
            ws.receive_json()

    # 5. Root path "/" is not a valid WebSocket route
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect("/") as ws:
            ws.receive_json()
