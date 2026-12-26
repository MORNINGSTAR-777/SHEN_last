"""Comprehensive tests for SHEN Detection Intelligence Upgrade.

Covers:
- Test A: Normal Ops & cold-start baseline honesty
- Test B: Subtle behavioral anomalies & deterministic rules
- Test C: Multi-event sequence correlation (potential vs confirmed)
- Test D: Full pipeline integration & risk non-double-counting
- Test E: Structured SOC analyst explainability provenance
- Test F: MITRE ATT&CK parent/sub-technique mapping & unmapped honesty
- Test G: Lightweight latency benchmark & API endpoints
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import time
import pytest
from fastapi.testclient import TestClient

from backend.main import app
from database.db import init_db
from intelligence.behavioral_engine import BehavioralAnomalyEngine
from intelligence.cross_tenant import CrossTenantIntelligenceCoordinator
from intelligence.mitre_catalogue import build_mitre_url, is_valid_technique_id
from intelligence.rule_engine import ExplainableRuleEngine
from intelligence.threat_intelligence import threat_intel_engine
from monitoring.collector import process_event_pipeline
from security.risk_engine import calculate_risk, compute_context_risk


@pytest.fixture(scope="module", autouse=True)
def setup_db():
    init_db()


def _ts(offset_seconds: int = 0) -> str:
    return (datetime(2026, 12, 25, 10, 0, 0, tzinfo=timezone.utc) + timedelta(seconds=offset_seconds)).isoformat()


def test_a_behavioral_cold_start_and_normal_ops():
    """Cold start returns insufficient_baseline with no fabricated anomaly score."""
    eng = BehavioralAnomalyEngine(min_samples=5)

    for i in range(4):
        res = eng.evaluate({
            "tenant_id": "T001",
            "rule": "Customer API Gateway Request",
            "event_type": "normal",
            "event_frequency": 2,
            "timestamp": _ts(i * 5),
            "output_fields": {"proc.name": "envoy-gateway"},
        })
        assert res["baseline_status"] == "insufficient_baseline"
        assert res["anomaly_score"] is None
        assert res["is_anomalous"] is False

    # 5th sample matures the baseline
    eng.evaluate({
        "tenant_id": "T001",
        "rule": "Customer API Gateway Request",
        "event_type": "normal",
        "event_frequency": 2,
        "timestamp": _ts(20),
        "output_fields": {"proc.name": "envoy-gateway"},
    })
    normal_res = eng.evaluate({
        "tenant_id": "T001",
        "rule": "Customer API Gateway Request",
        "event_type": "normal",
        "event_frequency": 2,
        "timestamp": _ts(25),
        "output_fields": {"proc.name": "envoy-gateway"},
    })
    assert normal_res["baseline_status"] == "ready"
    assert normal_res["is_anomalous"] is False
    assert normal_res["anomaly_score"] == 0.0


def test_b_subtle_behavioral_frequency_and_auth_anomalies():
    """Detects frequency burst relative to learned tenant baseline & auth failure->success."""
    eng = BehavioralAnomalyEngine(min_samples=5)
    for i in range(6):
        eng.evaluate({
            "tenant_id": "T002",
            "rule": "Azure Application Gateway Request",
            "event_type": "normal",
            "event_frequency": 2,
            "timestamp": _ts(i * 5),
            "output_fields": {"proc.name": "appgw-ingress"},
        })

    burst_res = eng.evaluate({
        "tenant_id": "T002",
        "rule": "Azure Application Gateway Request",
        "event_type": "normal",
        "event_frequency": 18,
        "timestamp": _ts(40),
        "output_fields": {"proc.name": "appgw-ingress"},
    })
    assert burst_res["is_anomalous"] is True
    assert burst_res["anomaly_score"] is not None and burst_res["anomaly_score"] > 20.0
    assert any(a["code"] == "frequency_burst" for a in burst_res["anomalies"])

    # Repeated failed auth followed by success
    for i in range(3):
        eng.evaluate({
            "tenant_id": "T002",
            "rule": "Microsoft Entra Authentication Failed",
            "event_type": "normal",
            "output": "Invalid credentials denied",
            "event_frequency": 2,
            "timestamp": _ts(60 + i * 5),
            "output_fields": {"proc.name": "entra-oidc"},
        })
    auth_ok = eng.evaluate({
        "tenant_id": "T002",
        "rule": "Microsoft Entra Authentication",
        "event_type": "normal",
        "output": "SSO sign-in succeeded",
        "event_frequency": 2,
        "timestamp": _ts(80),
        "output_fields": {"proc.name": "entra-oidc"},
    })
    assert any(a["code"] == "auth_success_after_failures" for a in auth_ok["anomalies"])


def test_b_rule_engine_no_benign_false_positives_and_catches_attacks():
    """Routine cloud operations never trigger rules; subtle attacks trigger deterministic rules."""
    reng = ExplainableRuleEngine(window_seconds=300)

    benign_cases = [
        {"tenant_id": "T001", "rule": "EC2 Health Check", "event_type": "normal", "output_fields": {"proc.name": "kubelet-prober"}},
        {"tenant_id": "T001", "rule": "Customer API Gateway Request", "event_type": "normal", "network_indicator": True, "output_fields": {"proc.name": "envoy-gateway"}},
        {"tenant_id": "T003", "rule": "BigQuery Read Operation", "event_type": "normal", "output_fields": {"proc.name": "bq-worker"}},
    ]
    for ev in benign_cases:
        res = reng.evaluate(ev)
        assert res["matched"] is False, f"Unexpected rule match on benign event: {ev['rule']} -> {res['rule_ids']}"

    # Auth failure burst -> success triggers SHEN-R001
    for i in range(2):
        reng.evaluate({
            "tenant_id": "T001",
            "rule": "Authentication Request Failed",
            "output": "Login denied",
            "timestamp": _ts(i * 10),
        })
    r1 = reng.evaluate({
        "tenant_id": "T001",
        "rule": "Authentication Request",
        "output": "OIDC session validated",
        "timestamp": _ts(25),
    })
    assert "SHEN-R001" in r1["rule_ids"]

    # Shell spawn triggers SHEN-R003 with T1059.004
    r3 = reng.evaluate({
        "tenant_id": "T001",
        "rule": "Terminal shell in container",
        "event_type": "process",
        "privilege_indicator": True,
        "timestamp": _ts(30),
        "output_fields": {"proc.name": "bash"},
    })
    assert "SHEN-R003" in r3["rule_ids"]
    shell_match = next(m for m in r3["matches"] if m["rule_id"] == "SHEN-R003")
    assert shell_match["mitre_technique_id"] == "T1059.004"

    # Multi-tenant suspicious burst triggers SHEN-R008
    r_multi = reng.evaluate({
        "tenant_id": "T002",
        "rule": "Privilege escalation via setuid",
        "event_type": "privilege",
        "privilege_indicator": True,
        "timestamp": _ts(40),
        "output_fields": {"proc.name": "sudo"},
    })
    assert "SHEN-R002" in r_multi["rule_ids"]
    assert "SHEN-R008" in r_multi["rule_ids"]


def test_c_sequence_correlation_distinguishes_potential_and_confirmed():
    """2 related stages -> potential_correlation; >=3 stages -> confirmed_sequence."""
    coord = CrossTenantIntelligenceCoordinator(window_seconds=300)

    e1 = {
        "event_id": 101,
        "tenant_id": "T003",
        "rule": "Authentication Request Failed",
        "event_type": "normal",
        "is_suspicious": True,
        "timestamp": _ts(0),
    }
    e2 = {
        "event_id": 102,
        "tenant_id": "T003",
        "rule": "Read sensitive file untrusted",
        "event_type": "file",
        "file_access_indicator": True,
        "is_suspicious": True,
        "timestamp": _ts(15),
    }
    e3 = {
        "event_id": 103,
        "tenant_id": "T003",
        "rule": "Suspicious outbound connection to C2",
        "event_type": "network",
        "network_indicator": True,
        "is_suspicious": True,
        "timestamp": _ts(30),
    }

    coord.recent_events.append(e1)
    assert coord.evaluate_event_sequence(e1) is None

    coord.recent_events.append(e2)
    seq2 = coord.evaluate_event_sequence(e2)
    assert seq2 is not None
    assert seq2["correlation_type"] == "potential_correlation"
    assert seq2["stage_count"] == 2

    coord.recent_events.append(e3)
    seq3 = coord.evaluate_event_sequence(e3)
    assert seq3 is not None
    assert seq3["correlation_type"] == "confirmed_sequence"
    assert seq3["stage_count"] == 3


def test_d_risk_engine_no_double_counting():
    """compute_context_risk anchors on strongest signal instead of summing duplicates."""
    ctx, meta = compute_context_risk(
        privilege_indicator=True,
        incident_info={"context_risk": 90.0},
        sequence_correlation={"context_risk_boost": 72.0},
        behavioral_result={"baseline_status": "ready", "is_anomalous": True, "anomaly_score": 65.0},
        rule_result={"matched": True, "highest_severity": "high"},
    )
    assert ctx == 90.0
    assert meta["dominant_source"] == "cross_cloud_incident"
    risk = calculate_risk(ml_confidence=80.0, event_severity=90.0, context_risk=ctx)
    assert risk.score == round(0.5 * 80.0 + 0.3 * 90.0 + 0.2 * 90.0, 2)


def test_e_and_f_full_pipeline_explainability_and_mitre():
    """Full pipeline returns structured explanation, provenance, valid MITRE URL, and fast latency."""
    t0 = time.perf_counter()
    res = process_event_pipeline({
        "tenant_id": "T001",
        "namespace": "tenant-aws",
        "rule": "Terminal shell in container",
        "priority": "Critical",
        "event_type": "process",
        "process_category": "shell",
        "privilege_indicator": True,
        "network_indicator": False,
        "file_access_indicator": False,
        "event_frequency": 15,
        "output": "Interactive terminal bash spawned in container web-prod",
        "output_fields": {"proc.name": "bash"},
        "ground_truth": 1,
    })
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert elapsed_ms < 500.0, f"Single-event detection pipeline too slow: {elapsed_ms:.1f}ms"
    assert res["detection_id"].startswith("DET-")
    assert "structured_explanation" in res
    se = res["structured_explanation"]
    for key in (
        "what_happened",
        "why_detected",
        "what_was_unusual",
        "supporting_evidence",
        "model_explanation",
        "why_analyst_should_care",
        "recommended_next_steps",
        "detection_sources",
    ):
        assert key in se
    assert len(res["detection_sources"]) >= 1
    assert res["threat_intel"]["is_mapped"] is True
    assert is_valid_technique_id(res["threat_intel"]["technique_id"])
    assert res["threat_intel"]["technique_url"] == build_mitre_url("T1059.004")

    # Unmapped suspicious event uses honest label
    unmapped = threat_intel_engine.map_event_to_att_ck({
        "rule": "Opaque vendor telemetry alert",
        "event_type": "process",
        "is_suspicious": True,
        "tenant_id": "T002",
    })
    assert unmapped["is_mapped"] is False
    assert "not confidently mapped" in unmapped["technique_name"].lower()
    assert unmapped["technique_url"] is None


def test_g_new_detection_api_endpoints():
    """Verify /api/detection/rules and /api/detection/baselines work cleanly."""
    client = TestClient(app)
    r_rules = client.get("/api/detection/rules")
    assert r_rules.status_code == 200
    body = r_rules.json()
    assert body["version"] == "1.0.0"
    assert len(body["rules"]) >= 8

    r_base = client.get("/api/detection/baselines")
    assert r_base.status_code == 200
    base_body = r_base.json()
    assert "T001" in base_body["tenants"]
    assert "T002" in base_body["tenants"]
    assert "T003" in base_body["tenants"]
