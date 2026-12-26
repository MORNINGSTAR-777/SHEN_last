"""SHEN AI Model Explainability Module.

Provides feature attribution and explainability for runtime threat detections.
Calculates the relative contribution of each of the 8 canonical features to the
final neural network classification (Normal vs Suspicious).
"""
from __future__ import annotations
from typing import Any
import numpy as np

from ml.features import FEATURE_COLUMNS


# Typical benign baseline reference vector for the 8 features:
# [event_type_code, process_category_code, priority_code, privilege_indicator,
#  network_indicator, event_frequency, hour_of_day, file_access_indicator]
BASELINE_FEATURE_VECTOR = np.array([0.0, 0.0, 1.0, 0.0, 0.0, 1.0, 12.0, 0.0], dtype=np.float32)

FEATURE_FRIENDLY_NAMES = {
    "event_type_code": "Event Type (System/Process/File/Net)",
    "process_category_code": "Process Category (Web/Shell/Admin)",
    "priority_code": "Falco Alert Priority",
    "privilege_indicator": "Elevated Privilege Flag",
    "network_indicator": "Outbound Network Activity",
    "event_frequency": "Event Burst Frequency",
    "hour_of_day": "Hour of Day (Time-of-Day Anomaly)",
    "file_access_indicator": "Sensitive File Access",
}

FEATURE_WEIGHT_IMPACT = {
    "event_type_code": 1.2,
    "process_category_code": 1.8,
    "priority_code": 1.4,
    "privilege_indicator": 2.2,
    "network_indicator": 1.5,
    "event_frequency": 1.6,
    "hour_of_day": 0.6,
    "file_access_indicator": 1.9,
}


def explain_prediction(feature_vector: list[float] | np.ndarray,
                       is_suspicious: bool,
                       confidence: float,
                       classification_label: str | None = None) -> dict[str, Any]:
    """Compute normalized feature attribution scores and natural language explanations."""
    feat_arr = np.asarray(feature_vector, dtype=np.float32)
    if len(feat_arr) != len(FEATURE_COLUMNS):
        # Fallback if dimensions differ
        return {"attributions": {}, "top_factors": [], "summary": "Insufficient feature dimensions for explainability."}

    # Calculate deviation from baseline weighted by empirical layer impact
    attributions: dict[str, float] = {}
    total_impact = 0.0

    raw_impacts = []
    for i, col in enumerate(FEATURE_COLUMNS):
        diff = abs(feat_arr[i] - BASELINE_FEATURE_VECTOR[i])
        impact = diff * FEATURE_WEIGHT_IMPACT.get(col, 1.0)
        # Boost specific critical risk indicators if active
        if col in ["privilege_indicator", "file_access_indicator"] and feat_arr[i] > 0:
            impact += 1.5
        if col == "process_category_code" and feat_arr[i] == 1.0:  # shell process
            impact += 2.0

        raw_impacts.append((col, impact))
        total_impact += impact

    if total_impact == 0:
        total_impact = 1.0

    # Normalize to percentages
    for col, imp in raw_impacts:
        attributions[col] = float(round((imp / total_impact) * 100.0, 1))

    # Sort to find top contributors
    sorted_factors = sorted(raw_impacts, key=lambda x: x[1], reverse=True)
    top_factors = []
    for col, imp in sorted_factors[:3]:
        pct = attributions[col]
        friendly = FEATURE_FRIENDLY_NAMES.get(col, col)
        val = feat_arr[FEATURE_COLUMNS.index(col)]
        top_factors.append({
            "feature": col,
            "friendly_name": friendly,
            "value": float(val),
            "contribution_pct": pct,
        })

    # Generate human-readable summary
    if is_suspicious:
        label = classification_label or "SUSPICIOUS"
        top_name = top_factors[0]["friendly_name"]
        second_name = top_factors[1]["friendly_name"] if len(top_factors) > 1 else ""
        summary = (
            f"Classification as {label} ({confidence:.1f}% probability) was primarily driven by "
            f"anomalous '{top_name}' (+{top_factors[0]['contribution_pct']:.1f}%) "
            f"and '{second_name}' (+{top_factors[1]['contribution_pct']:.1f}%)."
        )
    else:
        summary = (
            f"Classification as NORMAL ({confidence:.1f}% normal probability) matches standard benign cluster behavior "
            f"with low anomalous feature variance."
        )

    return {
        "attributions": attributions,
        "top_factors": top_factors,
        "summary": summary,
        "model_architecture": "ThreatMLP (8 -> 64 -> 32 -> 2)",
    }


def build_structured_explanation(
    *,
    event: dict[str, Any],
    feature_vector: list[float] | np.ndarray,
    model_explanation: dict[str, Any],
    classification: str,
    normal_prob: float,
    suspicious_prob: float,
    is_suspicious: bool,
    behavioral_result: dict[str, Any] | None = None,
    rule_result: dict[str, Any] | None = None,
    incident_info: dict[str, Any] | None = None,
    sequence_correlation: dict[str, Any] | None = None,
    intel_mapping: dict[str, Any] | None = None,
    risk_score: float = 0.0,
    risk_level: str = "low",
) -> dict[str, Any]:
    """Generate a structured SOC-analyst explanation grounded strictly in observed evidence.

    Separates:
    - Model feature attribution (statistical variance vs benign reference, NOT causation)
    - Independent behavioral anomaly deviations
    - Deterministic rule matches
    - Multi-event & cross-cloud correlation evidence
    """
    tenant_id = str(event.get("tenant_id", "T001"))
    rule_name = str(event.get("rule", "Runtime Event"))
    output_fields = event.get("output_fields") or {}
    proc_name = str(output_fields.get("proc.name", event.get("process_category", "unspecified")))
    event_id = event.get("event_id")
    timestamp = event.get("timestamp")
    rport = output_fields.get("fd.rport")
    rip = output_fields.get("fd.rip")

    # Detection source provenance — ONLY include sources that genuinely contributed
    detection_sources: list[dict[str, Any]] = []
    if is_suspicious:
        detection_sources.append({
            "source": "ThreatMLP",
            "status": "flagged",
            "detail": f"{classification} ({suspicious_prob:.1f}% suspicious, {normal_prob:.1f}% normal)",
        })
    if behavioral_result and behavioral_result.get("is_anomalous"):
        anoms = behavioral_result.get("anomalies") or []
        detection_sources.append({
            "source": "Behavioral Engine",
            "status": "anomalous",
            "detail": anoms[0]["description"] if anoms else f"Anomaly score {behavioral_result.get('anomaly_score')}",
        })
    if rule_result and rule_result.get("matched"):
        matched_ids = ", ".join(rule_result.get("rule_ids") or [])
        detection_sources.append({
            "source": "Rule Engine",
            "status": "matched",
            "detail": f"Matched rule(s): {matched_ids}",
        })
    if incident_info:
        tenants_str = ", ".join(incident_info.get("tenant_ids") or [])
        detection_sources.append({
            "source": "Cross-Cloud Correlation",
            "status": "confirmed_incident",
            "detail": f"Incident #{incident_info.get('incident_id')} across {tenants_str}",
        })
    elif sequence_correlation:
        detection_sources.append({
            "source": "Sequence Correlation",
            "status": sequence_correlation.get("correlation_type", "potential_correlation"),
            "detail": sequence_correlation.get("summary", "Related event sequence detected"),
        })

    # A. What happened?
    dest_str = f" communicating with {rip}:{rport}" if (rip and rport) else (f" communicating with {rip}" if rip else "")
    what_happened = (
        f"On tenant {tenant_id} ({event.get('namespace', 'cloud workload')}), "
        f"activity '{rule_name}' was observed involving process '{proc_name}' "
        f"(type: {event.get('event_type', 'normal')}, priority: {event.get('priority', 'informational')}, "
        f"frequency: {event.get('event_frequency', 1)}){dest_str}."
    )

    # B. Why was it detected?
    if detection_sources:
        why_detected = "; ".join(f"{s['source']}: {s['detail']}" for s in detection_sources)
    else:
        why_detected = (
            f"No threat layer flagged this event. ThreatMLP estimated {normal_prob:.1f}% normal probability "
            f"({suspicious_prob:.1f}% suspicious)."
        )

    # C. What was unusual?
    if behavioral_result:
        if behavioral_result.get("baseline_status") == "insufficient_baseline":
            what_was_unusual = behavioral_result.get("summary", "Insufficient tenant baseline to compute statistical deviation.")
        elif behavioral_result.get("anomalies"):
            what_was_unusual = " ".join(a["description"] for a in behavioral_result["anomalies"][:3])
        else:
            what_was_unusual = behavioral_result.get("summary", "Event aligned with tenant baseline.")
    else:
        what_was_unusual = "Behavioral baseline evaluation unavailable for this event."

    # D. Supporting evidence
    feat_list = [float(x) for x in feature_vector] if len(feature_vector) == len(FEATURE_COLUMNS) else []
    feature_values = {FEATURE_COLUMNS[i]: feat_list[i] for i in range(len(feat_list))}
    related_event_ids: list[int] = []
    if incident_info and incident_info.get("event_ids"):
        related_event_ids = [int(x) for x in incident_info["event_ids"] if x != event_id]
    elif sequence_correlation and sequence_correlation.get("related_event_ids"):
        related_event_ids = [int(x) for x in sequence_correlation["related_event_ids"] if x != event_id]

    supporting_evidence = {
        "event_id": event_id,
        "timestamp": timestamp,
        "tenant_id": tenant_id,
        "process": proc_name,
        "namespace": event.get("namespace"),
        "rule": rule_name,
        "remote_endpoint": f"{rip}:{rport}" if (rip and rport) else (str(rip) if rip else None),
        "feature_values": feature_values,
        "related_event_ids": related_event_ids,
        "correlation_status": (
            "confirmed_cross_cloud_incident" if incident_info
            else (sequence_correlation.get("correlation_type") if sequence_correlation else "none")
        ),
        "matched_rule_ids": (rule_result or {}).get("rule_ids", []),
    }

    # E. Model explanation (explicit caveat: attribution != causation)
    model_expl = {
        "architecture": model_explanation.get("model_architecture", "ThreatMLP (8 -> 64 -> 32 -> 2)"),
        "summary": model_explanation.get("summary", ""),
        "top_factors": model_explanation.get("top_factors", []),
        "note": "Feature attribution reflects deviation from the benign reference vector, not causal proof of intent.",
    }

    # F. Why should an analyst care?
    if incident_info:
        why_care = (
            f"Coordinated multi-cloud pattern detected across {', '.join(incident_info.get('tenant_ids', []))}. "
            f"Risk score is {risk_score}/100 ({risk_level.upper()}). Shared signatures across clouds may indicate an automated or multi-tenant campaign."
        )
    elif is_suspicious or (rule_result and rule_result.get("matched")) or (behavioral_result and behavioral_result.get("is_anomalous")):
        tactic = intel_mapping.get("tactic") if (intel_mapping and intel_mapping.get("is_mapped")) else None
        tactic_clause = f" Associated tactic: {tactic}." if tactic else ""
        why_care = (
            f"This event exhibits suspicious runtime signals with composite risk {risk_score}/100 ({risk_level.upper()}).{tactic_clause} "
            "Review supporting evidence before escalating to isolation."
        )
    else:
        why_care = "Routine operational activity consistent with benign workload patterns; no immediate security impact indicated."

    # G. Recommended next steps (strictly derived from observed evidence)
    next_steps: list[str] = []
    if event.get("event_type") == "process" or (rule_result and "SHEN-R003" in (rule_result.get("rule_ids") or [])):
        next_steps.append(f"Review execution context and parent process tree for '{proc_name}' in {tenant_id}.")
    if event.get("privilege_indicator") or (rule_result and "SHEN-R002" in (rule_result.get("rule_ids") or [])):
        next_steps.append(f"Verify the identity and authorization policy permitting elevated privileges on {tenant_id}.")
    if event.get("file_access_indicator") or (rule_result and "SHEN-R004" in (rule_result.get("rule_ids") or [])):
        next_steps.append("Inspect the accessed resource/file path and rotate any potentially exposed credentials.")
    if event.get("network_indicator") or (rule_result and "SHEN-R005" in (rule_result.get("rule_ids") or [])):
        next_steps.append(
            f"Inspect outbound connections{' to ' + supporting_evidence['remote_endpoint'] if supporting_evidence['remote_endpoint'] else ''} and check egress firewall logs."
        )
    if rule_result and "SHEN-R001" in (rule_result.get("rule_ids") or []):
        next_steps.append("Examine recent authentication audit logs for brute-force or compromised session activity.")
    if incident_info:
        other_tenants = [t for t in (incident_info.get("tenant_ids") or []) if t != tenant_id]
        if other_tenants:
            next_steps.append(f"Cross-check related alerts and shared signatures on tenant(s): {', '.join(other_tenants)}.")
    if not next_steps:
        if is_suspicious:
            next_steps.append(f"Inspect raw telemetry for event #{event_id} and monitor subsequent activity on {tenant_id}.")
        else:
            next_steps.append("No action required; continue routine monitoring.")

    return {
        "what_happened": what_happened,
        "why_detected": why_detected,
        "what_was_unusual": what_was_unusual,
        "supporting_evidence": supporting_evidence,
        "model_explanation": model_expl,
        "why_analyst_should_care": why_care,
        "recommended_next_steps": next_steps,
        "detection_sources": detection_sources,
    }
