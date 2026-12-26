"""Tests for MITRE ATT&CK mapping accuracy, URL validation, and production DB safety."""
from __future__ import annotations

import os
import pytest

from database.db import (
    init_db,
    record_event,
    record_technique_mapping,
    get_technique_mappings,
    get_threat_intel_overview,
)
from intelligence.mitre_catalogue import (
    MITRE_ATTACK_CATALOGUE,
    build_mitre_url,
    is_valid_technique_id,
)
from intelligence.threat_intelligence import threat_intel_engine
from monitoring.collector import process_event_pipeline


@pytest.fixture(scope="module", autouse=True)
def setup_db():
    init_db()


def test_normal_api_gateway_benign_baseline():
    """Case A: Normal API gateway request stays benign baseline with no fake technique."""
    ev = {
        "rule": "Customer API Gateway Request",
        "priority": "Informational",
        "event_type": "normal",
        "is_suspicious": False,
        "ground_truth": 0,
        "output": "HTTP GET /api/v1/orders/status from authenticated client",
        "output_fields": {"proc.name": "envoy-gateway"},
        "tenant_id": "T001",
    }
    mapping = threat_intel_engine.map_event_to_att_ck(ev)
    assert mapping["is_mapped"] is False
    assert mapping["technique_id"] == "UNMAPPED"
    assert mapping["mapping_status"] == "benign_baseline"
    assert mapping["technique_name"] == "Benign Baseline"
    assert mapping["technique_url"] is None


def test_privilege_escalation_sudo_and_setuid_links():
    """Case B: Setuid escalation with sudo maps to T1548.003; pure setuid maps to T1548.001."""
    sudo_ev = {
        "rule": "Privilege escalation via setuid",
        "priority": "Alert",
        "event_type": "privilege",
        "privilege_indicator": True,
        "output": "User www-data invoked sudo without administrative token",
        "output_fields": {"proc.name": "sudo"},
        "tenant_id": "T001",
    }
    sudo_map = threat_intel_engine.map_event_to_att_ck(sudo_ev)
    assert sudo_map["is_mapped"] is True
    assert sudo_map["technique_id"] == "T1548.003"
    assert sudo_map["technique_name"] == "Abuse Elevation Control Mechanism: Sudo and Sudo Caching"
    assert sudo_map["technique_url"] == "https://attack.mitre.org/techniques/T1548/003/"

    pure_setuid_ev = {
        "rule": "Privilege escalation via setuid",
        "priority": "Alert",
        "event_type": "privilege",
        "privilege_indicator": True,
        "output": "Binary executed with SUID bit enabled",
        "output_fields": {"proc.name": "pkexec"},
        "tenant_id": "T002",
    }
    setuid_map = threat_intel_engine.map_event_to_att_ck(pure_setuid_ev)
    assert setuid_map["is_mapped"] is True
    assert setuid_map["technique_id"] == "T1548.001"
    assert setuid_map["technique_url"] == "https://attack.mitre.org/techniques/T1548/001/"


def test_parent_technique_and_catalogue_urls():
    """Case C: Parent techniques produce correct parent URLs and T1070.003 is in catalogue."""
    assert build_mitre_url("T1548") == "https://attack.mitre.org/techniques/T1548/"
    assert build_mitre_url("T1496") == "https://attack.mitre.org/techniques/T1496/"
    assert build_mitre_url("T1046") == "https://attack.mitre.org/techniques/T1046/"
    assert "T1070.003" in MITRE_ATTACK_CATALOGUE
    assert build_mitre_url("T1070.003") == "https://attack.mitre.org/techniques/T1070/003/"


def test_suspicious_event_without_mapping():
    """Case D: Suspicious event with no matching rule stays unmapped_suspicious."""
    ev = {
        "rule": "Unusual kernel syscall deviation",
        "priority": "Warning",
        "event_type": "process",
        "is_suspicious": True,
        "ground_truth": 1,
        "output": "Unexpected behavioral anomaly detected",
        "output_fields": {"proc.name": "custom_worker"},
        "tenant_id": "T003",
    }
    mapping = threat_intel_engine.map_event_to_att_ck(ev)
    assert mapping["is_mapped"] is False
    assert mapping["technique_id"] == "UNMAPPED"
    assert mapping["mapping_status"] == "unmapped_suspicious"
    assert mapping["technique_url"] is None


def test_invalid_technique_id_rejected():
    """Case E: Invalid technique IDs never produce malformed URLs."""
    for bad in ("UNMAPPED", "T-UNMAPPED", "T12", "../etc/passwd", "javascript:alert(1)", "", None):
        assert is_valid_technique_id(bad) is False
        assert build_mitre_url(bad) is None


def test_no_sh_substring_false_positive():
    """Regression: words containing 'sh' (shadow, ssh, hash, dashboard) do not map to T1059.004."""
    for benign_rule, proc in [
        ("Dashboard telemetry refresh", "telemetry-agent"),
        ("File hash verification", "checksum-svc"),
        ("Cache flush completed", "redis-worker"),
    ]:
        m = threat_intel_engine.map_event_to_att_ck({
            "rule": benign_rule,
            "priority": "Informational",
            "event_type": "normal",
            "is_suspicious": False,
            "output_fields": {"proc.name": proc},
            "tenant_id": "T001",
        })
        assert m["technique_id"] == "UNMAPPED"
        assert m["mapping_status"] == "benign_baseline"


def test_historical_and_live_db_mappings():
    """Cases F & G: Historical DB rows and live pipeline rows expose accurate URLs and statuses."""
    # Historical unmapped suspicious event
    eid_susp = record_event(
        tenant_id="T001",
        timestamp="2026-12-25T05:00:00+00:00",
        rule="Custom behavioral anomaly",
        priority="warning",
        event_type="process",
        is_suspicious=True,
        confidence=78.0,
        ground_truth=1,
    )
    record_technique_mapping(
        event_id=eid_susp,
        technique_id="UNMAPPED",
        technique_name="Unmapped Suspicious Activity",
        tactic="Unattributed",
        confidence=0.0,
        rationale="Suspicious event without matching MITRE rule.",
        evidence="{}",
        tenant_id="T001",
    )

    # Historical valid technique mapping
    eid_hist = record_event(
        tenant_id="T002",
        timestamp="2026-12-25T05:01:00+00:00",
        rule="Privilege escalation via setuid",
        priority="alert",
        event_type="privilege",
        is_suspicious=True,
        confidence=91.0,
        ground_truth=1,
    )
    record_technique_mapping(
        event_id=eid_hist,
        technique_id="T1548.003",
        technique_name="Abuse Elevation Control Mechanism: Sudo and Sudo Caching",
        tactic="Privilege Escalation",
        confidence=0.88,
        rationale="Historical sudo mapping.",
        evidence='{"process_name": "sudo"}',
        tenant_id="T002",
    )

    # Live runtime mapping via collector pipeline
    live = process_event_pipeline({
        "rule": "Privilege escalation via setuid",
        "priority": "Alert",
        "namespace": "tenant-gcp",
        "output": "User www-data invoked sudo without administrative token",
        "output_fields": {"k8s.ns.name": "tenant-gcp", "proc.name": "sudo"},
        "ground_truth": 1,
    })
    assert live["threat_intel"]["technique_id"] == "T1548.003"
    assert live["threat_intel"]["technique_url"] == "https://attack.mitre.org/techniques/T1548/003/"

    rows = get_technique_mappings(limit=10)
    by_eid = {r["event_id"]: r for r in rows}
    assert by_eid[eid_susp]["mapping_status"] == "unmapped_suspicious"
    assert by_eid[eid_susp]["technique_url"] is None
    assert by_eid[eid_hist]["mapping_status"] == "mapped"
    assert by_eid[eid_hist]["technique_url"] == "https://attack.mitre.org/techniques/T1548/003/"
    assert by_eid[live["event_id"]]["mapping_status"] == "mapped"
    assert by_eid[live["event_id"]]["technique_url"] == "https://attack.mitre.org/techniques/T1548/003/"

    ov = get_threat_intel_overview()
    assert ov["suspicious_unmapped_events"] >= 1
    assert ov["mapped_events"] >= 2
    assert ov["benign_baseline_events"] + ov["suspicious_unmapped_events"] == ov["unmapped_events"]
    assert ov["mapped_events"] + ov["unmapped_events"] == ov["total_events_analyzed"]


def test_postgres_url_does_not_silently_fallback_to_sqlite(monkeypatch):
    """Production safety: configured PostgreSQL URL must raise instead of falling back to SQLite."""
    import importlib
    import database.db as db_mod

    monkeypatch.setenv("DATABASE_URL", "postgresql://invalid:invalid@127.0.0.1:1/nonexistent?sslmode=disable")
    monkeypatch.setattr(db_mod, "DATABASE_URL", "postgresql+psycopg://invalid:invalid@127.0.0.1:1/nonexistent?sslmode=disable&connect_timeout=1")
    monkeypatch.setattr(db_mod, "IS_POSTGRES", True)
    monkeypatch.setattr(db_mod, "_sqlalchemy_engine", None)
    try:
        with pytest.raises(Exception):
            db_mod.get_connection()
    finally:
        db_mod.dispose_engine()
