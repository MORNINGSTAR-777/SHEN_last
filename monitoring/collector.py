"""SHEN Real-Time Runtime Event Collector & Threat Processor.

Receives Falco/Falcosidekick webhook events, resolves tenant identities,
extracts the standardized 8-feature vector, performs neural network inference,
correlates cross-tenant signatures, computes composite risk scores, and
proposes adaptive security policies.
"""
from __future__ import annotations
import json
import logging
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional
import numpy as np
from fastapi import FastAPI, HTTPException, Request

import math
from ml.features import event_to_features, EVENT_TYPES, PROCESS_TYPES

# Consistent classification decision thresholds (0-100 percentage scale):
# NORMAL:         N >= 90% AND S <= 10%
# SECURITY ALERT: N < 90%  OR  S > 10%
NORMAL_PROB_THRESHOLD = 90.0
SUSPICIOUS_PROB_THRESHOLD = 10.0


def classify_probabilities(normal_prob: float, suspicious_prob: float) -> dict[str, Any]:
    """Classify ThreatMLP probabilities on a 0-100 percentage scale.

    Returns a canonical decision dictionary without altering model probability outputs.
    Invalid or non-complementary probability pairs are logged and routed for security review.
    """
    try:
        n = float(normal_prob)
        s = float(suspicious_prob)
    except (TypeError, ValueError):
        logger.warning("Invalid non-numeric ThreatMLP probabilities: N=%r S=%r", normal_prob, suspicious_prob)
        return {
            "is_normal": False,
            "is_suspicious": True,
            "requires_security_review": True,
            "predicted_class": "Security Alert",
            "classification": "SECURITY ALERT",
            "valid_probabilities": False,
        }

    if not (math.isfinite(n) and math.isfinite(s)) or n < 0.0 or n > 100.0 or s < 0.0 or s > 100.0:
        logger.warning("Out-of-range ThreatMLP probabilities: N=%.4f S=%.4f", n, s)
        return {
            "is_normal": False,
            "is_suspicious": True,
            "requires_security_review": True,
            "predicted_class": "Security Alert",
            "classification": "SECURITY ALERT",
            "valid_probabilities": False,
        }

    if abs((n + s) - 100.0) > 1.0:
        logger.warning("Non-complementary ThreatMLP probabilities: N=%.4f S=%.4f (sum=%.4f)", n, s, n + s)

    is_normal = (n >= NORMAL_PROB_THRESHOLD) and (s <= SUSPICIOUS_PROB_THRESHOLD)
    if is_normal:
        return {
            "is_normal": True,
            "is_suspicious": False,
            "requires_security_review": False,
            "predicted_class": "Normal",
            "classification": "NORMAL",
            "valid_probabilities": True,
        }

    if s >= 90.0:
        return {
            "is_normal": False,
            "is_suspicious": True,
            "requires_security_review": True,
            "predicted_class": "High Suspicion Alert",
            "classification": "HIGH SUSPICION ALERT",
            "valid_probabilities": True,
        }

    return {
        "is_normal": False,
        "is_suspicious": True,
        "requires_security_review": True,
        "predicted_class": "Security Alert",
        "classification": "SECURITY ALERT",
        "valid_probabilities": True,
    }
from ml.model import ThreatNeuralNet
from ml.explainability import explain_prediction, build_structured_explanation
from security.risk_engine import calculate_risk, compute_context_risk
from security.enforcement import EnforcementManager
from intelligence.behavioral_engine import behavioral_engine
from intelligence.rule_engine import rule_engine
from intelligence.cross_tenant import (
    cross_tenant_coordinator,
    build_specific_signature,
)
from database.db import (
    record_event,
    create_alert,
    record_technique_mapping,
    update_tenant_telemetry,
)
from intelligence.threat_intelligence import threat_intel_engine
from intelligence.attack_graph import attack_graph_engine

logger = logging.getLogger("shen.collector")

app = FastAPI(title="SHEN Threat Ingestion & Processing Pipeline", version="1.0.0")

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_ROOT = Path(os.getenv("SHEN_DATA_DIR", BASE_DIR / "data"))
GLOBAL_CHECKPOINT = BASE_DIR / "ml" / "checkpoints" / "global_model.json"
TON_IOT_CHECKPOINT = BASE_DIR / "ml" / "checkpoints" / "ton_iot_model.json"

NAMESPACE_TO_TENANT = {
    "tenant-aws": ("T001", "tenant_aws"),
    "tenant-azure": ("T002", "tenant_azure"),
    "tenant-gcp": ("T003", "tenant_gcp"),
}

SEVERITY_SCORES = {
    "debug": 5.0,
    "informational": 15.0,
    "notice": 30.0,
    "warning": 55.0,
    "error": 75.0,
    "critical": 90.0,
    "alert": 95.0,
    "emergency": 100.0,
}

enforcement_mgr = EnforcementManager(simulate_kubectl=True)
_recent_events_window: list[dict[str, Any]] = []
_cached_model: Optional[ThreatNeuralNet] = None
_cached_model_name: str = "Heuristic-Baseline"
_cached_model_mtime: float = -1.0
_cached_model_path: Optional[Path] = None


def invalidate_model_cache() -> None:
    """Clear in-memory model cache so the next inference reloads updated FL weights."""
    global _cached_model, _cached_model_name, _cached_model_mtime, _cached_model_path
    _cached_model = None
    _cached_model_name = "Heuristic-Baseline"
    _cached_model_mtime = -1.0
    _cached_model_path = None


def get_active_model() -> tuple[Optional[ThreatNeuralNet], str]:
    """Load and cache the best available trained model checkpoint in memory."""
    global _cached_model, _cached_model_name, _cached_model_mtime, _cached_model_path
    for cp_path, name, model_id in [
        (GLOBAL_CHECKPOINT, "ThreatMLP-GlobalFedAvg", "global_model"),
        (TON_IOT_CHECKPOINT, "ThreatMLP-ToN-IoT", None),
    ]:
        if cp_path.exists():
            try:
                mtime = cp_path.stat().st_mtime
                if (
                    _cached_model is not None
                    and _cached_model_path == cp_path
                    and _cached_model_mtime == mtime
                ):
                    return _cached_model, _cached_model_name
                loaded = ThreatNeuralNet.load_checkpoint(cp_path, model_id=model_id)
                _cached_model = loaded
                _cached_model_name = name
                _cached_model_mtime = mtime
                _cached_model_path = cp_path
                return _cached_model, _cached_model_name
            except Exception as exc:
                logger.warning("Failed loading checkpoint %s: %s", cp_path, exc)
                continue
    return None, "Heuristic-Baseline"


def normalize_falco_payload(payload: dict[str, Any]) -> dict[str, Any]:
    output_fields = payload.get("output_fields") or {}
    namespace = (
        payload.get("namespace")
        or payload.get("k8s.ns.name")
        or output_fields.get("k8s.ns.name")
        or output_fields.get("k8s.ns")
        or ("tenant-azure" if payload.get("tenant_id") == "T002" else ("tenant-gcp" if payload.get("tenant_id") == "T003" else "tenant-aws"))
    )
    timestamp = payload.get("time") or payload.get("timestamp") or datetime.now(timezone.utc).isoformat()
    rule = payload.get("rule") or payload.get("rule_name") or "Runtime Security Trigger"
    priority = str(payload.get("priority") or "informational").lower()

    # Determine fallback event type & process category from rule & fields
    # (used when incoming webhook payload does not already supply canonical values)
    rule_lower = rule.lower()
    proc_name = str(output_fields.get("proc.name", "")).lower()

    if re.search(r"\b(shell|bash|sh|terminal|zsh)\b", rule_lower) or re.search(r"\b(shell|bash|sh|zsh)\b", proc_name):
        inferred_event_type = "process"
        inferred_process_category = "shell"
        privilege = True
    elif any(k in rule_lower for k in ["file", "shadow", "read sensitive", "passwd", "credentials"]):
        inferred_event_type = "file"
        inferred_process_category = "system"
        privilege = False
    elif (
        any(k in rule_lower for k in ["network", "outbound", "port", "connect"])
        or re.search(r"\bc2\b", rule_lower)
    ):
        inferred_event_type = "network"
        inferred_process_category = "web"
        privilege = False
    elif any(k in rule_lower for k in ["privilege", "setuid", "sudo", "root"]):
        inferred_event_type = "privilege"
        inferred_process_category = "system"
        privilege = True
    elif any(k in rule_lower for k in ["miner", "crypto", "burst", "xmrig"]):
        inferred_event_type = "process"
        inferred_process_category = "other"
        privilege = False
    else:
        inferred_event_type = "normal"
        inferred_process_category = "web"
        privilege = False

    # Preserve valid explicit canonical fields from the event payload when present
    raw_event_type = str(payload.get("event_type", "")).strip().lower()
    event_type = raw_event_type if raw_event_type in EVENT_TYPES else inferred_event_type

    raw_process_category = str(payload.get("process_category", "")).strip().lower()
    process_category = raw_process_category if raw_process_category in PROCESS_TYPES else inferred_process_category

    # Preserve explicit hour_of_day or derive it from the event timestamp (UTC)
    raw_hour = payload.get("hour_of_day")
    if isinstance(raw_hour, (int, float)) and not isinstance(raw_hour, bool):
        hour_of_day = int(raw_hour) % 24
    else:
        try:
            ts_str = str(timestamp).replace("Z", "+00:00")
            parsed_dt = datetime.fromisoformat(ts_str)
            hour_of_day = parsed_dt.astimezone(timezone.utc).hour if parsed_dt.tzinfo else parsed_dt.hour
        except (TypeError, ValueError):
            hour_of_day = datetime.now(timezone.utc).hour

    tenant_id, folder_name = NAMESPACE_TO_TENANT.get(namespace, ("UNKNOWN", "tenant_aws"))
    if tenant_id == "UNKNOWN" and "tenant_id" in payload:
        tenant_id = payload["tenant_id"]

    return {
        "timestamp": str(timestamp),
        "namespace": namespace,
        "tenant_id": tenant_id if tenant_id != "UNKNOWN" else "T001",
        "folder_name": folder_name,
        "rule": rule,
        "priority": priority,
        "process_category": process_category,
        "event_type": event_type,
        "privilege_indicator": payload.get("privilege_indicator", privilege),
        "network_indicator": payload.get("network_indicator", event_type == "network"),
        "file_access_indicator": payload.get("file_access_indicator", event_type == "file"),
        "event_frequency": int(payload.get("frequency", payload.get("event_frequency", 1))),
        "hour_of_day": hour_of_day,
        "output": str(payload.get("output") or ""),
        "output_fields": output_fields,
        "ground_truth": int(payload.get("ground_truth", 0)),
        "sanitized_signature": build_specific_signature(
            {
                "rule": rule,
                "process_category": process_category,
                "output_fields": output_fields,
                "network_indicator": payload.get("network_indicator", event_type == "network"),
            }
        ),
    }


def process_event_pipeline(raw_payload: dict[str, Any]) -> dict[str, Any]:
    """Execute the full SHEN threat pipeline on one event."""
    global _recent_events_window

    event = normalize_falco_payload(raw_payload)
    tenant_id = event["tenant_id"]

    # 1. Save raw event to tenant's isolated data directory (optional local backup; safe on read-only serverless)
    try:
        dest = DATA_ROOT / event["folder_name"] / "raw_events.jsonl"
        dest.parent.mkdir(parents=True, exist_ok=True)
        with open(dest, "a", encoding="utf-8") as f:
            f.write(json.dumps(event) + "\n")
    except Exception:
        pass

    # 2. Extract standardized 8-feature vector
    feat_vector = event_to_features(event)

    # 3. Neural Network Threat Classification
    model, model_name = get_active_model()
    if model:
        probs = model.predict_proba(np.array([feat_vector]))[0]
        normal_prob = float(probs[0] * 100.0)
        suspicious_prob = float(probs[1] * 100.0)
    else:
        # Transparent rule fallback if model not loaded
        rule_flagged = event["event_type"] in ["process", "privilege", "file"] or event["privilege_indicator"]
        normal_prob = 15.0 if rule_flagged else 95.0
        suspicious_prob = 85.0 if rule_flagged else 5.0

    # Apply the canonical 90/10 decision layer without altering model probabilities
    decision = classify_probabilities(normal_prob, suspicious_prob)
    is_suspicious = bool(decision["is_suspicious"])
    requires_security_review = bool(decision["requires_security_review"])
    predicted_class = decision["predicted_class"]
    classification = decision["classification"]
    ml_confidence = suspicious_prob if is_suspicious else normal_prob

    # 3b. Lightweight Behavioral Baseline Anomaly Detection (per-tenant rolling baseline)
    behavioral_result = behavioral_engine.evaluate(
        event=event,
        update_baseline=True,
        ml_is_suspicious=is_suspicious,
    )

    # 3c. Explainable Deterministic Rule-Based Detection
    rule_result = rule_engine.evaluate(
        event=event,
        behavioral_result=behavioral_result,
    )

    # Annotate event metadata for downstream correlation (non-destructive)
    event["behavioral_anomalous"] = bool(behavioral_result.get("is_anomalous", False))
    event["rule_matched"] = bool(rule_result.get("matched", False))

    # 4. Severity Score
    severity_score = SEVERITY_SCORES.get(event["priority"], 30.0)

    # 5. Persist Event to DB with detection outcome FIRST to obtain real event_id
    event_id = record_event(
        tenant_id=tenant_id,
        timestamp=event["timestamp"],
        rule=event["rule"],
        priority=event["priority"],
        process_category=event["process_category"],
        event_type=event["event_type"],
        raw_json=event,
        is_suspicious=is_suspicious,
        confidence=round(ml_confidence, 2),
        ground_truth=event.get("ground_truth", 0),
    )

    # Persist tenant-level live counters so /api/tenants, /api/stats, charts & chatbot stay accurate
    try:
        update_tenant_telemetry(
            tenant_id=tenant_id,
            is_suspicious=is_suspicious,
            requests_delta=1,
            sensor_status="alerting" if is_suspicious else "monitoring",
            detection_status="threat_flagged" if is_suspicious else "normal",
        )
    except Exception as exc:
        logger.warning("Failed updating tenant telemetry for %s: %s", tenant_id, exc)

    # Enrich event with generated event_id and detection outcomes
    event["event_id"] = event_id
    event["is_suspicious"] = is_suspicious
    event["ml_confidence"] = ml_confidence
    detection_id = f"DET-{event_id:04d}" if isinstance(event_id, int) else f"DET-{event_id}"

    # 6. Cross-tenant correlation & multi-event sequence correlation (now includes real event_id)
    _recent_events_window.append(event)
    if len(_recent_events_window) > 200:
        _recent_events_window = _recent_events_window[-200:]

    # Single source of truth: cross_tenant_coordinator evaluates sliding window & records/updates incidents
    incident_info = cross_tenant_coordinator.ingest_event_metadata(event)
    has_correlation = incident_info is not None
    sequence_correlation = cross_tenant_coordinator.evaluate_event_sequence(event)

    # Compute contextual risk C without double-counting identical underlying evidence
    context_risk, context_breakdown = compute_context_risk(
        privilege_indicator=bool(event.get("privilege_indicator", False)),
        incident_info=incident_info,
        sequence_correlation=sequence_correlation,
        behavioral_result=behavioral_result,
        rule_result=rule_result,
    )

    # 7. Composite Risk Calculation (0.5 * M + 0.3 * S + 0.2 * C)
    risk = calculate_risk(
        ml_confidence=suspicious_prob,
        event_severity=severity_score,
        context_risk=context_risk,
    )
    event["risk_score"] = risk.score

    # 8. Threat Intelligence & MITRE ATT&CK Mapping (storing authentic supporting_evidence)
    # Run before structured explanation so tactic/technique context can be included accurately.
    intel_event = dict(event)
    if (
        not intel_event.get("is_suspicious")
        and (rule_result.get("matched") or behavioral_result.get("is_anomalous"))
    ):
        # Preserve ML prediction on event, only inform unmapped-vs-benign status when rule/behavioral flagged
        intel_event["is_suspicious"] = True
    intel_mapping = threat_intel_engine.map_event_to_att_ck(intel_event)
    evidence_val = intel_mapping.get("supporting_evidence") or intel_mapping.get("evidence") or {}
    try:
        record_technique_mapping(
            event_id=event_id,
            technique_id=intel_mapping["technique_id"],
            technique_name=intel_mapping["technique_name"],
            tactic=intel_mapping["tactic"],
            confidence=intel_mapping["confidence"],
            rationale=intel_mapping["rationale"],
            evidence=json.dumps(evidence_val, default=str),
            tenant_id=tenant_id,
        )
    except Exception as exc:
        logger.warning("Failed persisting MITRE mapping for event #%s: %s", event_id, exc)

    # 9. Explainability (existing feature attribution + structured SOC analyst explanation)
    explanation = explain_prediction(
        feature_vector=feat_vector,
        is_suspicious=is_suspicious,
        confidence=round(ml_confidence, 2),
        classification_label=classification,
    )
    structured_explanation = build_structured_explanation(
        event=event,
        feature_vector=feat_vector,
        model_explanation=explanation,
        classification=classification,
        normal_prob=normal_prob,
        suspicious_prob=suspicious_prob,
        is_suspicious=is_suspicious,
        behavioral_result=behavioral_result,
        rule_result=rule_result,
        incident_info=incident_info,
        sequence_correlation=sequence_correlation,
        intel_mapping=intel_mapping,
        risk_score=risk.score,
        risk_level=risk.level,
    )
    explanation["structured"] = structured_explanation
    detection_sources = structured_explanation["detection_sources"]

    # Separate probability, confidence, risk, and severity explicitly
    risk_breakdown = {
        "formula": "R = 0.5*M + 0.3*S + 0.2*C",
        "model_probability_suspicious": round(suspicious_prob, 2),
        "model_probability_normal": round(normal_prob, 2),
        "model_confidence": round(ml_confidence, 2),
        "event_severity_input": round(severity_score, 2),
        "context_risk_input": round(context_risk, 2),
        "context_breakdown": context_breakdown,
        "composite_risk_score": risk.score,
        "severity_level": risk.level,
        "recommended_action": risk.recommended_action,
    }

    # 10. Attack Graph Ingestion (with traceable event_id and incident info)
    try:
        attack_graph_engine.ingest_runtime_event(
            event=event,
            intel_mapping=intel_mapping,
            incident_info=incident_info,
        )
    except Exception as exc:
        logger.warning("Failed updating attack graph for event #%s: %s", event_id, exc)

    alert_id = None
    enforcement = None

    # 11. Create Security Alert & Propose Adaptive Response only for events outside NORMAL (N>=90% AND S<=10%)
    if requires_security_review:
        alert_id = create_alert(
            tenant_id=tenant_id,
            event_type=event["event_type"],
            risk_score=risk.score,
            severity=risk.level,
            ml_confidence=round(suspicious_prob, 2),
            context_risk=round(context_risk, 2),
            details={
                "detection_id": detection_id,
                "event_id": event_id,
                "rule": event["rule"],
                "namespace": event["namespace"],
                "sanitized_signature": event["sanitized_signature"],
                "correlated": has_correlation,
                "features": feat_vector,
                "model_name": model_name,
                "normal_probability": round(normal_prob, 2),
                "suspicious_probability": round(suspicious_prob, 2),
                "ml_confidence": round(ml_confidence, 2),
                "predicted_class": predicted_class,
                "classification": classification,
                "requires_security_review": requires_security_review,
                "recommended_action": risk.recommended_action,
                "explanation": explanation,
                "structured_explanation": structured_explanation,
                "detection_sources": detection_sources,
                "behavioral_analysis": behavioral_result,
                "rule_matches": rule_result,
                "sequence_correlation": sequence_correlation,
                "incident_info": incident_info,
                "risk_breakdown": risk_breakdown,
                "threat_intel": intel_mapping,
            },
        )
        enforcement = enforcement_mgr.propose_action(
            alert_id=alert_id,
            tenant_id=tenant_id,
            namespace=event["namespace"],
            risk_level=risk.level,
            pod_name=event["output_fields"].get("proc.name"),
        )

    return {
        "status": "processed",
        "detection_id": detection_id,
        "event_id": event_id,
        "timestamp": event["timestamp"],
        "tenant_id": tenant_id,
        "rule": event["rule"],
        "priority": event["priority"],
        "event_type": event["event_type"],
        "sanitized_signature": event["sanitized_signature"],
        "is_suspicious": is_suspicious,
        "requires_security_review": requires_security_review,
        "predicted_class": predicted_class,
        "classification": classification,
        "normal_probability": round(normal_prob, 2),
        "suspicious_probability": round(suspicious_prob, 2),
        "ml_confidence": round(ml_confidence, 2),
        "context_risk": round(context_risk, 2),
        "risk_score": risk.score,
        "risk_level": risk.level,
        "risk_breakdown": risk_breakdown,
        "recommended_action": risk.recommended_action,
        "alert_id": alert_id,
        "enforcement": enforcement,
        "cross_tenant_correlated": has_correlation,
        "incident_info": incident_info,
        "sequence_correlation": sequence_correlation,
        "behavioral_analysis": behavioral_result,
        "rule_matches": rule_result,
        "detection_sources": detection_sources,
        "features": feat_vector,
        "explanation": explanation,
        "structured_explanation": structured_explanation,
        "model_name": model_name,
        "threat_intel": intel_mapping,
        "attack_graph_updated": True,
    }


@app.post("/falco")
async def receive_falco(request: Request) -> dict[str, Any]:
    """Ingest single Falcosidekick webhook event."""
    try:
        payload = await request.json()
    except Exception as exc:
        raise HTTPException(status_code=400, detail="Expected valid JSON") from exc

    return process_event_pipeline(payload)
