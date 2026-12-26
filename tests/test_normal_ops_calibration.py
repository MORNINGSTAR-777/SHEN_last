"""Calibration & feature-contract regression tests for Normal Ops vs Attack Campaign."""
from __future__ import annotations

import numpy as np
import pytest

from ml.features import FEATURE_COLUMNS, EVENT_TYPES, PROCESS_TYPES, event_to_features
from monitoring.collector import (
    classify_probabilities,
    get_active_model,
    normalize_falco_payload,
    process_event_pipeline,
)
from simulation.event_generator import (
    ATTACK_TEMPLATES,
    TENANT_BENIGN_TEMPLATES,
    generate_event,
)
from simulation.scenario_engine import scenario_engine


def test_feature_contract_eight_features_and_normalization():
    """TEST F: Verify canonical 8-feature vector and fix for 'c2'/'ec2' & payload preservation."""
    assert len(FEATURE_COLUMNS) == 8
    assert FEATURE_COLUMNS == [
        "event_type_code",
        "process_category_code",
        "priority_code",
        "privilege_indicator",
        "network_indicator",
        "event_frequency",
        "hour_of_day",
        "file_access_indicator",
    ]

    # EC2 Health Check must NOT match 'c2' substring as network attack traffic
    ec2_raw = {
        "tenant_id": "T001",
        "namespace": "tenant-aws",
        "rule": "EC2 Health Check",
        "priority": "Debug",
        "output_fields": {"proc.name": "kubelet-prober"},
    }
    ec2_norm = normalize_falco_payload(ec2_raw)
    assert ec2_norm["event_type"] == "normal"

    # Explicit payload event_type, process_category, and hour_of_day must be preserved
    bq_event = {
        "tenant_id": "T003",
        "namespace": "tenant-gcp",
        "rule": "BigQuery Read Operation",
        "priority": "Informational",
        "event_type": "normal",
        "process_category": "web",
        "privilege_indicator": False,
        "network_indicator": False,
        "file_access_indicator": False,
        "event_frequency": 2,
        "hour_of_day": 14,
        "output_fields": {"proc.name": "bq-worker"},
    }
    bq_norm = normalize_falco_payload(bq_event)
    assert bq_norm["event_type"] == "normal"
    assert bq_norm["process_category"] == "web"
    assert bq_norm["hour_of_day"] == 14
    vec = event_to_features(bq_norm)
    assert len(vec) == 8
    assert vec == [0.0, 0.0, 1.0, 0.0, 0.0, 2.0, 14.0, 0.0]

    # C2 attack rule must still be inferred as network when event_type is omitted
    c2_raw = {
        "tenant_id": "T001",
        "namespace": "tenant-aws",
        "rule": "Suspicious outbound connection to C2",
        "priority": "Critical",
        "output_fields": {"proc.name": "curl"},
    }
    c2_norm = normalize_falco_payload(c2_raw)
    assert c2_norm["event_type"] == "network"

    # Explicit API Gateway Request event_type='normal' must remain 'normal'
    api_gw = {
        "tenant_id": "T001",
        "namespace": "tenant-aws",
        "rule": "Customer API Gateway Request",
        "priority": "Informational",
        "event_type": "normal",
        "process_category": "web",
        "network_indicator": True,
        "event_frequency": 2,
        "hour_of_day": 3,
    }
    api_norm = normalize_falco_payload(api_gw)
    assert api_norm["event_type"] == "normal"
    assert api_norm["hour_of_day"] == 3


@pytest.mark.parametrize("tenant_id", ["T001", "T002", "T003"])
def test_tenant_normal_ops_predominantly_normal(tenant_id: str):
    """TESTS A, B, C: Each cloud tenant's Normal Ops yields <10% suspicious rate via real ThreatMLP."""
    model, _ = get_active_model()
    assert model is not None, "Expected active ThreatMLP checkpoint to be loaded"

    templates = TENANT_BENIGN_TEMPLATES[tenant_id]
    total = 0
    suspicious = 0
    for hour in range(24):
        for tpl in templates:
            for freq in range(tpl["frequency_range"][0], tpl["frequency_range"][1] + 1):
                ev = {
                    **tpl,
                    "tenant_id": tenant_id,
                    "namespace": {
                        "T001": "tenant-aws",
                        "T002": "tenant-azure",
                        "T003": "tenant-gcp",
                    }[tenant_id],
                    "event_frequency": freq,
                    "frequency": freq,
                    "hour_of_day": hour,
                }
                norm = normalize_falco_payload(ev)
                feat = event_to_features(norm)
                probs = model.predict_proba(np.array([feat]))[0]
                total += 1
                if probs[1] >= 0.5:
                    suspicious += 1

    susp_rate = suspicious / max(1, total)
    assert susp_rate < 0.10, (
        f"Tenant {tenant_id} Normal Ops suspicious rate {susp_rate*100:.2f}% "
        f"({suspicious}/{total}) exceeded 10% target"
    )


def test_complete_normal_ops_runs_below_10_pct_suspicious():
    """TEST D: Representative multi-run Normal Ops simulations remain well below 10% suspicious."""
    model, _ = get_active_model()
    assert model is not None

    for run_idx in range(3):
        scenario_engine.reset()
        suspicious = 0
        total = 60
        for _ in range(total):
            ev = scenario_engine.next_event("normal_operations")
            norm = normalize_falco_payload(ev)
            feat = event_to_features(norm)
            probs = model.predict_proba(np.array([feat]))[0]
            if probs[1] >= 0.5:
                suspicious += 1
        assert suspicious / total < 0.10, f"Run {run_idx+1}: {suspicious}/{total} suspicious"


def test_attack_campaign_templates_remain_detected():
    """TEST E: Attack Campaign templates still preserve canonical features and high suspicious scores."""
    model, _ = get_active_model()
    assert model is not None

    for tpl in ATTACK_TEMPLATES:
        ev = generate_event(
            mode="attack_simulation",
            tenant_override="T001",
            force_suspicious=True,
            template_override=tpl,
        )
        norm = normalize_falco_payload(ev)
        assert norm["event_type"] == tpl["event_type"]
        assert norm["process_category"] == tpl["process_category"]
        feat = event_to_features(norm)
        probs = model.predict_proba(np.array([feat]))[0]
        assert probs[1] >= 0.90, (
            f"Attack template '{tpl['rule']}' dropped to {probs[1]*100:.2f}% suspicious"
        )


@pytest.mark.parametrize(
    ("normal_prob", "suspicious_prob", "expected_normal", "expected_label"),
    [
        (95.0, 5.0, True, "NORMAL"),
        (90.0, 10.0, True, "NORMAL"),
        (89.0, 11.0, False, "SECURITY ALERT"),
        (70.0, 30.0, False, "SECURITY ALERT"),
        (50.0, 50.0, False, "SECURITY ALERT"),
        (0.0, 100.0, False, "HIGH SUSPICION ALERT"),
        (float("nan"), 5.0, False, "SECURITY ALERT"),
        (-5.0, 105.0, False, "SECURITY ALERT"),
    ],
)
def test_classification_90_10_boundaries(
    normal_prob: float,
    suspicious_prob: float,
    expected_normal: bool,
    expected_label: str,
):
    """TEST C: Verify canonical 90/10 probability classification boundaries."""
    decision = classify_probabilities(normal_prob, suspicious_prob)
    assert decision["is_normal"] is expected_normal
    assert decision["is_suspicious"] is (not expected_normal)
    assert decision["requires_security_review"] is (not expected_normal)
    assert decision["classification"] == expected_label


def test_explainability_summary_rounds_contribution_pct():
    """Verify explainability summary does not emit raw float precision noise."""
    from ml.explainability import explain_prediction

    exp = explain_prediction(
        feature_vector=[1.0, 4.0, 5.0, 0.0, 1.0, 46.0, 7.0, 0.0],
        is_suspicious=True,
        confidence=100.0,
        classification_label="HIGH SUSPICION ALERT",
    )
    assert "HIGH SUSPICION ALERT" in exp["summary"]
    assert "79.59999" not in exp["summary"]
    assert "+79.6%" in exp["summary"]
