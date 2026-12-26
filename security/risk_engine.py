"""Transparent example risk score for Project 170."""
from dataclasses import dataclass
from typing import Any, Optional


@dataclass(frozen=True)
class RiskResult:
    score: float
    level: str
    recommended_action: str


def calculate_risk(ml_confidence: float, event_severity: float, context_risk: float) -> RiskResult:
    values = (ml_confidence, event_severity, context_risk)
    if any(not 0 <= float(value) <= 100 for value in values):
        raise ValueError("All inputs must be between 0 and 100")
    score = 0.5 * ml_confidence + 0.3 * event_severity + 0.2 * context_risk
    score = round(score, 2)
    if score <= 30:
        return RiskResult(score, "low", "monitor")
    if score <= 70:
        return RiskResult(score, "medium", "recommend_restriction")
    return RiskResult(score, "high", "request_admin_approved_isolation")


def compute_context_risk(
    *,
    privilege_indicator: bool = False,
    incident_info: Optional[dict[str, Any]] = None,
    sequence_correlation: Optional[dict[str, Any]] = None,
    behavioral_result: Optional[dict[str, Any]] = None,
    rule_result: Optional[dict[str, Any]] = None,
) -> tuple[float, dict[str, Any]]:
    """Compute bounded contextual risk C in [0, 100] without double-counting evidence.

    Takes the strongest independent contextual signal as the anchor rather than
    summing overlapping indicators from the same underlying event.
    """
    candidates: dict[str, float] = {
        "baseline": 45.0 if privilege_indicator else 15.0,
    }

    if incident_info:
        candidates["cross_cloud_incident"] = float(incident_info.get("context_risk", 85.0))
    if sequence_correlation:
        candidates["sequence_correlation"] = float(sequence_correlation.get("context_risk_boost", 52.0))
    if behavioral_result and behavioral_result.get("baseline_status") == "ready":
        anom_score = behavioral_result.get("anomaly_score")
        if anom_score is not None and behavioral_result.get("is_anomalous"):
            candidates["behavioral_anomaly"] = float(min(85.0, max(20.0, anom_score)))
    if rule_result and rule_result.get("matched"):
        sev = rule_result.get("highest_severity", "medium")
        rule_ctx = {"low": 35.0, "medium": 55.0, "high": 75.0, "critical": 90.0}.get(sev, 50.0)
        candidates["rule_match"] = rule_ctx

    dominant_source = max(candidates, key=lambda k: candidates[k])
    score = round(min(100.0, max(0.0, candidates[dominant_source])), 2)

    return score, {
        "context_risk_score": score,
        "dominant_source": dominant_source,
        "candidate_signals": {k: round(v, 2) for k, v in candidates.items()},
        "aggregation_method": "max_independent_signal (prevents double-counting)",
    }
