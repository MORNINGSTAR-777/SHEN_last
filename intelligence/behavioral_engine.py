"""SHEN Lightweight Behavioral Anomaly Detection Engine.

Maintains isolated per-tenant rolling baselines for:
- AWS (T001)
- Azure (T002)
- GCP (T003)

Uses robust, lightweight statistical methods (rolling median, Median Absolute Deviation
(MAD), rolling event frequency windows, process/destination/file novelty tracking,
and learned hour-of-day distributions) — zero deep-learning overhead and no model
retraining per event.

Cold-start honesty: when a tenant has fewer than `min_samples` baseline observations,
the engine returns `baseline_status = "insufficient_baseline"` and `anomaly_score = None`
instead of fabricating deviation scores.
"""
from __future__ import annotations

from collections import Counter, deque
from datetime import datetime, timezone
import math
import statistics
from typing import Any, Optional

DEFAULT_MIN_BASELINE_SAMPLES = 5
MAX_TENANT_HISTORY = 200
MAX_RULE_HISTORY = 60
AUTH_FAIL_WINDOW_SECONDS = 300


def _parse_ts(raw_ts: Any) -> Optional[datetime]:
    if not raw_ts:
        return None
    try:
        dt = datetime.fromisoformat(str(raw_ts).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except (TypeError, ValueError):
        return None


def _is_failed_auth(event: dict[str, Any]) -> bool:
    text = f"{event.get('rule', '')} {event.get('output', '')}".lower()
    auth_terms = ("auth", "login", "signin", "sign-in", "oidc", "token", "credential", "ssh")
    fail_terms = ("fail", "failed", "denied", "invalid", "unauthorized", "reject", "brute")
    return any(t in text for t in auth_terms) and any(t in text for t in fail_terms)


def _is_auth_event(event: dict[str, Any]) -> bool:
    text = f"{event.get('rule', '')} {event.get('output', '')}".lower()
    return any(t in text for t in ("auth", "login", "signin", "sign-in", "oidc", "sso", "entra", "cognito"))


def _median_and_mad(values: list[float]) -> tuple[float, float]:
    med = float(statistics.median(values))
    abs_devs = [abs(v - med) for v in values]
    mad = float(statistics.median(abs_devs))
    return med, mad


class TenantBaseline:
    """Bounded rolling statistical baseline for a single cloud tenant."""

    def __init__(self, tenant_id: str, max_history: int = MAX_TENANT_HISTORY) -> None:
        self.tenant_id = tenant_id
        self.max_history = max_history
        self.sample_count = 0
        self.frequencies: deque[float] = deque(maxlen=max_history)
        self.rule_frequencies: dict[str, deque[float]] = {}
        self.process_counts: Counter[str] = Counter()
        self.event_type_counts: Counter[str] = Counter()
        self.hour_counts: Counter[int] = Counter()
        self.destination_counts: Counter[str] = Counter()
        self.file_access_flags: deque[int] = deque(maxlen=max_history)
        self.privilege_flags: deque[int] = deque(maxlen=max_history)
        self.network_flags: deque[int] = deque(maxlen=max_history)
        self.failed_auth_timestamps: deque[datetime] = deque(maxlen=50)
        self.recent_event_timestamps: deque[datetime] = deque(maxlen=max_history)

    def _extract_proc(self, event: dict[str, Any]) -> str:
        of = event.get("output_fields") or {}
        proc = of.get("proc.name") or event.get("process_name") or event.get("process_category") or "unknown"
        return str(proc).strip().lower()

    def _extract_dest(self, event: dict[str, Any]) -> Optional[str]:
        of = event.get("output_fields") or {}
        rip = of.get("fd.rip") or event.get("remote_ip")
        rport = of.get("fd.rport") or event.get("remote_port")
        if rip and rport:
            return f"{rip}:{rport}"
        if rip:
            return str(rip)
        if rport:
            return f"port:{rport}"
        return None

    def update(self, event: dict[str, Any], is_benign_update: bool = True) -> None:
        """Update tenant baseline.

        Only benign/low-risk observations update the statistical center (frequencies,
        hour distribution, known processes) so active attacks cannot poison the baseline.
        Security counters like failed auth timestamps are always tracked.
        """
        ts = _parse_ts(event.get("timestamp")) or datetime.now(timezone.utc)
        self.recent_event_timestamps.append(ts)

        if _is_failed_auth(event):
            self.failed_auth_timestamps.append(ts)

        if not is_benign_update:
            return

        freq = float(max(0, int(event.get("event_frequency", event.get("frequency", 1)) or 1)))
        self.frequencies.append(freq)

        rule_key = str(event.get("rule", "unknown")).strip().lower()
        if rule_key not in self.rule_frequencies:
            self.rule_frequencies[rule_key] = deque(maxlen=MAX_RULE_HISTORY)
        self.rule_frequencies[rule_key].append(freq)

        proc = self._extract_proc(event)
        self.process_counts[proc] += 1

        ev_type = str(event.get("event_type", "normal")).strip().lower()
        self.event_type_counts[ev_type] += 1

        hour = int(event.get("hour_of_day", ts.hour)) % 24
        self.hour_counts[hour] += 1

        dest = self._extract_dest(event)
        if dest:
            self.destination_counts[dest] += 1

        self.file_access_flags.append(1 if event.get("file_access_indicator") else 0)
        self.privilege_flags.append(1 if event.get("privilege_indicator") else 0)
        self.network_flags.append(1 if event.get("network_indicator") else 0)
        self.sample_count += 1

    def snapshot(self) -> dict[str, Any]:
        freqs = list(self.frequencies)
        if freqs:
            med, mad = _median_and_mad(freqs)
        else:
            med, mad = None, None
        return {
            "tenant_id": self.tenant_id,
            "sample_count": self.sample_count,
            "status": "ready" if self.sample_count >= DEFAULT_MIN_BASELINE_SAMPLES else "insufficient_baseline",
            "median_frequency": round(med, 2) if med is not None else None,
            "mad_frequency": round(mad, 2) if mad is not None else None,
            "known_processes": sorted(self.process_counts.keys())[:20],
            "known_event_types": dict(self.event_type_counts),
            "known_destinations": sorted(self.destination_counts.keys())[:20],
            "active_hours_count": len(self.hour_counts),
            "file_access_rate": round(sum(self.file_access_flags) / len(self.file_access_flags), 3) if self.file_access_flags else None,
            "privilege_rate": round(sum(self.privilege_flags) / len(self.privilege_flags), 3) if self.privilege_flags else None,
            "network_rate": round(sum(self.network_flags) / len(self.network_flags), 3) if self.network_flags else None,
        }


class BehavioralAnomalyEngine:
    """Evaluates normalized events against tenant-specific rolling behavioral baselines."""

    def __init__(self, min_samples: int = DEFAULT_MIN_BASELINE_SAMPLES) -> None:
        self.min_samples = min_samples
        self.tenants: dict[str, TenantBaseline] = {
            "T001": TenantBaseline("T001"),
            "T002": TenantBaseline("T002"),
            "T003": TenantBaseline("T003"),
        }

    def reset(self) -> None:
        """Clear all tenant baselines cleanly on simulation reset/start."""
        self.tenants = {
            "T001": TenantBaseline("T001"),
            "T002": TenantBaseline("T002"),
            "T003": TenantBaseline("T003"),
        }

    def _get_tenant(self, tenant_id: str) -> TenantBaseline:
        tid = str(tenant_id or "T001").upper()
        if tid not in self.tenants:
            self.tenants[tid] = TenantBaseline(tid)
        return self.tenants[tid]

    def get_all_baselines(self) -> dict[str, dict[str, Any]]:
        return {tid: tb.snapshot() for tid, tb in sorted(self.tenants.items())}

    def evaluate(
        self,
        event: dict[str, Any],
        update_baseline: bool = True,
        ml_is_suspicious: bool = False,
    ) -> dict[str, Any]:
        """Evaluate an event against its tenant baseline and optionally update the baseline.

        Returns an honest structured analysis dict. On cold start (`sample_count < min_samples`),
        `baseline_status` is `"insufficient_baseline"` and `anomaly_score` is `None`.
        """
        tenant_id = str(event.get("tenant_id", "T001")).upper()
        tb = self._get_tenant(tenant_id)
        ts = _parse_ts(event.get("timestamp")) or datetime.now(timezone.utc)
        freq = float(max(0, int(event.get("event_frequency", event.get("frequency", 1)) or 1)))
        proc = tb._extract_proc(event)
        ev_type = str(event.get("event_type", "normal")).strip().lower()
        dest = tb._extract_dest(event)
        hour = int(event.get("hour_of_day", ts.hour)) % 24
        priv_flag = bool(event.get("privilege_indicator", False))
        net_flag = bool(event.get("network_indicator", False))
        file_flag = bool(event.get("file_access_indicator", False))

        # Count recent failed auth attempts in rolling window BEFORE updating
        recent_auth_fails = sum(
            1 for fts in tb.failed_auth_timestamps
            if abs((ts - fts).total_seconds()) <= AUTH_FAIL_WINDOW_SECONDS
        )
        is_fail_auth = _is_failed_auth(event)
        is_auth_ev = _is_auth_event(event)

        if tb.sample_count < self.min_samples:
            # Cold-start: never fabricate anomaly scores; still report deterministic auth failure bursts
            cold_anomalies: list[dict[str, Any]] = []
            if is_fail_auth and recent_auth_fails >= 2:
                cold_anomalies.append({
                    "category": "authentication",
                    "code": "repeated_auth_failures",
                    "severity": "medium",
                    "description": (
                        f"Repeated authentication failures observed on {tenant_id}: "
                        f"{recent_auth_fails + 1} failed attempts within {AUTH_FAIL_WINDOW_SECONDS}s."
                    ),
                    "metric": "failed_auth_count_window",
                    "observed": recent_auth_fails + 1,
                    "baseline": 0,
                })
            if update_baseline:
                allow_update = (not ml_is_suspicious) and (not is_fail_auth) and (not priv_flag) and (not file_flag)
                tb.update(event, is_benign_update=allow_update)
            return {
                "baseline_status": "insufficient_baseline",
                "tenant_id": tenant_id,
                "baseline_samples": tb.sample_count,
                "min_samples_required": self.min_samples,
                "is_anomalous": len(cold_anomalies) > 0,
                "anomaly_score": None,
                "anomalies": cold_anomalies,
                "summary": (
                    f"Insufficient baseline for {tenant_id} ({tb.sample_count}/{self.min_samples} benign samples). "
                    "Statistical deviation scoring is deferred until baseline matures."
                    if not cold_anomalies
                    else cold_anomalies[0]["description"]
                ),
                "deviations": {},
            }

        anomalies: list[dict[str, Any]] = []
        deviations: dict[str, Any] = {}
        score = 0.0

        # --- 5.1 Frequency anomaly (robust median/MAD + ratio) ---
        freqs = list(tb.frequencies)
        med, mad = _median_and_mad(freqs)
        effective_med = max(1.0, med)
        ratio = freq / effective_med
        # Modified z-score with floor scale to avoid dividing by 0 on flat normal workloads
        scale = max(1.0, 1.4826 * mad)
        robust_z = (freq - med) / scale
        deviations["frequency"] = {
            "observed": round(freq, 2),
            "baseline_median": round(med, 2),
            "baseline_mad": round(mad, 2),
            "ratio_to_baseline": round(ratio, 2),
            "robust_z_score": round(robust_z, 2),
        }
        if ratio >= 3.0 and robust_z >= 3.0 and freq >= 5.0:
            sev = "high" if ratio >= 8.0 or freq >= 25.0 else "medium"
            pts = min(40.0, 18.0 + ratio * 2.5)
            score += pts
            anomalies.append({
                "category": "frequency",
                "code": "frequency_burst",
                "severity": sev,
                "description": (
                    f"Event frequency ({int(freq)}) was {ratio:.1f}x higher than the established "
                    f"{tenant_id} baseline median ({med:.1f}, robust z={robust_z:.1f})."
                ),
                "metric": "event_frequency",
                "observed": freq,
                "baseline": round(med, 2),
                "ratio": round(ratio, 2),
            })

        # --- 5.2 Authentication anomaly ---
        if is_fail_auth and recent_auth_fails >= 2:
            pts = min(35.0, 15.0 + recent_auth_fails * 6.0)
            score += pts
            anomalies.append({
                "category": "authentication",
                "code": "repeated_auth_failures",
                "severity": "high" if recent_auth_fails >= 4 else "medium",
                "description": (
                    f"Repeated failed authentication on {tenant_id}: {recent_auth_fails + 1} failures "
                    f"within {AUTH_FAIL_WINDOW_SECONDS}s."
                ),
                "metric": "failed_auth_count_window",
                "observed": recent_auth_fails + 1,
                "baseline": 0,
            })
        elif is_auth_ev and not is_fail_auth and recent_auth_fails >= 2:
            score += 28.0
            anomalies.append({
                "category": "authentication",
                "code": "auth_success_after_failures",
                "severity": "high",
                "description": (
                    f"Authentication succeeded on {tenant_id} after {recent_auth_fails} recent failed attempts "
                    f"within {AUTH_FAIL_WINDOW_SECONDS}s."
                ),
                "metric": "failed_auth_before_success",
                "observed": recent_auth_fails,
                "baseline": 0,
            })

        # --- 5.3 Resource / Sensitive file access anomaly ---
        base_file_rate = sum(tb.file_access_flags) / max(1, len(tb.file_access_flags))
        deviations["file_access_rate"] = {
            "observed": 1.0 if file_flag else 0.0,
            "baseline_rate": round(base_file_rate, 3),
        }
        if file_flag and base_file_rate < 0.05:
            score += 28.0
            anomalies.append({
                "category": "resource_access",
                "code": "unusual_sensitive_file_access",
                "severity": "high" if ev_type == "file" else "medium",
                "description": (
                    f"Sensitive file access on {tenant_id} deviates from tenant baseline "
                    f"(baseline file-access rate: {base_file_rate * 100:.1f}%)."
                ),
                "metric": "file_access_indicator",
                "observed": 1.0,
                "baseline": round(base_file_rate, 3),
            })

        # --- 5.4 Network anomaly ---
        base_net_rate = sum(tb.network_flags) / max(1, len(tb.network_flags))
        deviations["network"] = {
            "observed_indicator": 1.0 if net_flag else 0.0,
            "baseline_rate": round(base_net_rate, 3),
            "destination": dest,
            "destination_seen_before": bool(dest and dest in tb.destination_counts),
        }
        if dest and dest not in tb.destination_counts and net_flag and tb.sample_count >= self.min_samples:
            # Novel destination combined with elevated frequency or explicit port/external cue
            if ratio >= 2.0 or (":4444" in dest or ":1337" in dest or ":8888" in dest):
                score += 25.0
                anomalies.append({
                    "category": "network",
                    "code": "unusual_outbound_destination",
                    "severity": "high" if (":4444" in dest or ":1337" in dest) else "medium",
                    "description": (
                        f"First-seen outbound destination '{dest}' from {tenant_id} "
                        f"with frequency ratio {ratio:.1f}x vs baseline."
                    ),
                    "metric": "destination",
                    "observed": dest,
                    "baseline": "unseen_destination",
                })
        elif net_flag and base_net_rate < 0.05 and ratio >= 2.5:
            score += 20.0
            anomalies.append({
                "category": "network",
                "code": "unexpected_network_activity",
                "severity": "medium",
                "description": (
                    f"Unexpected outbound network activity on {tenant_id} "
                    f"(baseline rate: {base_net_rate * 100:.1f}%, freq ratio: {ratio:.1f}x)."
                ),
                "metric": "network_indicator",
                "observed": 1.0,
                "baseline": round(base_net_rate, 3),
            })

        # --- 5.5 Process & privilege anomalies ---
        base_priv_rate = sum(tb.privilege_flags) / max(1, len(tb.privilege_flags))
        deviations["privilege_rate"] = {
            "observed": 1.0 if priv_flag else 0.0,
            "baseline_rate": round(base_priv_rate, 3),
        }
        if priv_flag and base_priv_rate < 0.05:
            score += 30.0
            anomalies.append({
                "category": "privilege",
                "code": "unusual_privilege_transition",
                "severity": "high",
                "description": (
                    f"Elevated privilege activity on {tenant_id} deviates from baseline "
                    f"(baseline privilege rate: {base_priv_rate * 100:.1f}%)."
                ),
                "metric": "privilege_indicator",
                "observed": 1.0,
                "baseline": round(base_priv_rate, 3),
            })

        known_proc = tb.process_counts.get(proc, 0)
        deviations["process"] = {
            "observed": proc,
            "seen_count": known_proc,
        }
        if known_proc == 0 and tb.sample_count >= 10:
            # Novel process is a low-to-moderate signal on its own; never alone marks routine cloud services as critical
            proc_sev = "medium" if (priv_flag or file_flag or ratio >= 2.5) else "low"
            pts = 18.0 if proc_sev == "medium" else 8.0
            score += pts
            anomalies.append({
                "category": "process",
                "code": "novel_process_execution",
                "severity": proc_sev,
                "description": (
                    f"Process '{proc}' has not been observed in the {tenant_id} baseline "
                    f"({tb.sample_count} samples)."
                ),
                "metric": "process_name",
                "observed": proc,
                "baseline": "unseen_process",
            })

        # --- 5.6 Time-based anomaly (ONLY relative to learned baseline with sufficient hour diversity) ---
        total_hour_obs = sum(tb.hour_counts.values())
        hour_count = tb.hour_counts.get(hour, 0)
        # Require enough samples across multiple hours before flagging a timing deviation
        if len(tb.hour_counts) >= 6 and total_hour_obs >= 24:
            expected_hour_share = hour_count / total_hour_obs
            deviations["time_of_day"] = {
                "observed_hour_utc": hour,
                "baseline_share_pct": round(expected_hour_share * 100.0, 2),
                "distinct_hours_observed": len(tb.hour_counts),
            }
            if expected_hour_share < 0.01 and (priv_flag or file_flag or ratio >= 2.5):
                score += 12.0
                anomalies.append({
                    "category": "timing",
                    "code": "unusual_activity_hour",
                    "severity": "low",
                    "description": (
                        f"Activity at {hour:02d}:00 UTC is rare for {tenant_id} "
                        f"({expected_hour_share * 100:.1f}% of baseline) and coincides with elevated risk signals."
                    ),
                    "metric": "hour_of_day",
                    "observed": hour,
                    "baseline": f"{expected_hour_share * 100:.1f}% share",
                })

        anomaly_score = round(min(100.0, score), 2)
        is_anomalous = len(anomalies) > 0 and anomaly_score >= 18.0

        # Update baseline only with benign, non-anomalous telemetry so attacks don't drift the baseline
        if update_baseline:
            allow_update = (
                (not ml_is_suspicious)
                and (not is_anomalous)
                and (not is_fail_auth)
                and (not priv_flag)
                and (not file_flag)
            )
            tb.update(event, is_benign_update=allow_update)

        if anomalies:
            summary = anomalies[0]["description"]
        else:
            summary = (
                f"Activity on {tenant_id} aligns with established tenant baseline "
                f"({tb.sample_count} samples; median freq {med:.1f})."
            )

        return {
            "baseline_status": "ready",
            "tenant_id": tenant_id,
            "baseline_samples": tb.sample_count,
            "min_samples_required": self.min_samples,
            "is_anomalous": is_anomalous,
            "anomaly_score": anomaly_score,
            "anomalies": anomalies,
            "deviations": deviations,
            "summary": summary,
        }


behavioral_engine = BehavioralAnomalyEngine()
