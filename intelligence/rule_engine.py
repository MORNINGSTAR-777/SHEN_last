"""SHEN Explainable Rule-Based Detection Engine.

Provides deterministic, versioned security detection rules operating alongside
ThreatMLP and the behavioral baseline engine. Each rule records unique IDs,
trigger conditions, required evidence, severity recommendation, certainty,
optional MITRE ATT&CK mapping, and human-readable explanations.

Carefully avoids triggering on routine cloud API requests, database reads,
or health checks.
"""
from __future__ import annotations

from collections import deque
from datetime import datetime, timezone
import re
from typing import Any, Optional

RULE_ENGINE_VERSION = "1.0.0"

_SHELL_PROC_RE = re.compile(r"\b(?:bash|sh|zsh|dash|ksh|terminal|shell)\b", re.IGNORECASE)
_SUDO_RE = re.compile(r"\bsudo\b", re.IGNORECASE)
_SETUID_RE = re.compile(r"\b(?:setuid|setgid|suid|pkexec)\b", re.IGNORECASE)
_ADMIN_CONTAINER_RE = re.compile(r"\b(?:nsenter|crictl|docker\s+exec|runc|kubectl\s+exec)\b", re.IGNORECASE)
_SENSITIVE_FILE_RE = re.compile(r"(?:/etc/shadow|/etc/passwd|aws_secret|\.aws/credentials|kubeconfig|id_rsa|read\s+sensitive\s+file)", re.IGNORECASE)
_MINER_RE = re.compile(r"\b(?:xmrig|cryptominer|cryptocurrency|mining\s+pool|stratum\+tcp)\b", re.IGNORECASE)
_C2_RE = re.compile(r"(?:\bc2\b|command\s+and\s+control|malicious\s+ip|port\s+4444|:4444\b|:1337\b)", re.IGNORECASE)
_BENIGN_EXCLUSION_RE = re.compile(
    r"(?:health\s+check|liveness|readiness|api\s+gateway\s+request|database\s+(?:read|microservice)\s+query|"
    r"cloudwatch\s+metrics|cloud\s+logging\s+event|bigquery\s+read|s3\s+object\s+retrieval|"
    r"azure\s+storage\s+access|cloud\s+storage\s+read|application\s+monitoring|telemetry\s+dispatch)",
    re.IGNORECASE,
)


def _parse_ts(raw_ts: Any) -> datetime:
    if raw_ts:
        try:
            dt = datetime.fromisoformat(str(raw_ts).replace("Z", "+00:00"))
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except (TypeError, ValueError):
            pass
    return datetime.now(timezone.utc)


def _is_failed_auth(text: str) -> bool:
    auth_terms = ("auth", "login", "signin", "sign-in", "oidc", "token", "credential", "ssh")
    fail_terms = ("fail", "failed", "denied", "invalid", "unauthorized", "reject")
    return any(t in text for t in auth_terms) and any(t in text for t in fail_terms)


def _is_successful_auth(text: str) -> bool:
    auth_terms = ("auth", "login", "signin", "sign-in", "oidc", "sso", "entra", "cognito")
    fail_terms = ("fail", "failed", "denied", "invalid", "unauthorized", "reject")
    return any(t in text for t in auth_terms) and not any(t in text for t in fail_terms)


RULE_CATALOGUE: list[dict[str, Any]] = [
    {
        "rule_id": "SHEN-R001",
        "version": RULE_ENGINE_VERSION,
        "rule_name": "Repeated Failed Authentication Followed by Success",
        "description": "Detects credential-stuffing or brute-force access patterns where multiple failed authentication attempts precede a successful login on the same tenant.",
        "trigger_conditions": ">= 2 failed auth events within 300s followed by a successful auth event on the same tenant.",
        "severity_recommendation": "high",
        "confidence": 0.85,
        "mitre_technique_id": "T1078",
        "mitre_tactic": "Initial Access",
    },
    {
        "rule_id": "SHEN-R002",
        "version": RULE_ENGINE_VERSION,
        "rule_name": "Unexpected Privilege Escalation",
        "description": "Detects sudo, setuid/setgid, or root privilege escalation execution inside cloud workloads.",
        "trigger_conditions": "Privilege indicator enabled or sudo/setuid/pkexec pattern observed without benign exclusion.",
        "severity_recommendation": "high",
        "confidence": 0.88,
        "mitre_technique_id": "T1548.003",
        "mitre_tactic": "Privilege Escalation",
    },
    {
        "rule_id": "SHEN-R003",
        "version": RULE_ENGINE_VERSION,
        "rule_name": "Suspicious Interactive Shell or Container Exec",
        "description": "Detects interactive Unix shells (bash/sh/zsh) or container administration binaries (nsenter/crictl/docker exec) spawned inside workloads.",
        "trigger_conditions": "Word-boundary shell binary or container admin command observed in process/rule/output.",
        "severity_recommendation": "high",
        "confidence": 0.90,
        "mitre_technique_id": "T1059.004",
        "mitre_tactic": "Execution",
    },
    {
        "rule_id": "SHEN-R004",
        "version": RULE_ENGINE_VERSION,
        "rule_name": "Sensitive File Access Combined with Unusual Execution",
        "description": "Detects access to sensitive credential databases or secret files (/etc/shadow, /etc/passwd, AWS/kubeconfig keys).",
        "trigger_conditions": "File access indicator or sensitive path match combined with untrusted/elevated execution context.",
        "severity_recommendation": "high",
        "confidence": 0.89,
        "mitre_technique_id": "T1003.008",
        "mitre_tactic": "Credential Access",
    },
    {
        "rule_id": "SHEN-R005",
        "version": RULE_ENGINE_VERSION,
        "rule_name": "Suspicious Outbound C2 Communication",
        "description": "Detects outbound network communication matching C2 indicators, non-standard ports (4444/1337), or occurring shortly after suspicious execution.",
        "trigger_conditions": "Network indicator active with C2/non-standard port indicator or recent suspicious execution on tenant.",
        "severity_recommendation": "high",
        "confidence": 0.84,
        "mitre_technique_id": "T1571",
        "mitre_tactic": "Command and Control",
    },
    {
        "rule_id": "SHEN-R006",
        "version": RULE_ENGINE_VERSION,
        "rule_name": "Repeated Access Attempts Against Sensitive Resources",
        "description": "Detects repeated sensitive file or credential access attempts on the same tenant within a short window.",
        "trigger_conditions": ">= 2 sensitive resource access events within 300s on the same tenant.",
        "severity_recommendation": "medium",
        "confidence": 0.80,
        "mitre_technique_id": "T1552.001",
        "mitre_tactic": "Credential Access",
    },
    {
        "rule_id": "SHEN-R007",
        "version": RULE_ENGINE_VERSION,
        "rule_name": "Resource Hijacking / Cryptominer Execution",
        "description": "Detects unauthorized cryptocurrency mining binaries or extreme compute burst execution signatures.",
        "trigger_conditions": "Known miner binary/pool term (e.g., xmrig, cryptominer) observed.",
        "severity_recommendation": "high",
        "confidence": 0.94,
        "mitre_technique_id": "T1496",
        "mitre_tactic": "Impact",
    },
    {
        "rule_id": "SHEN-R008",
        "version": RULE_ENGINE_VERSION,
        "rule_name": "Unusual Multi-Tenant Suspicious Activity Burst",
        "description": "Detects suspicious activity occurring across two or more cloud tenants within a 300s sliding window.",
        "trigger_conditions": ">= 2 distinct tenants emitting suspicious rule/execution signals within 300s.",
        "severity_recommendation": "high",
        "confidence": 0.82,
        "mitre_technique_id": None,
        "mitre_tactic": "Multi-Cloud Correlation",
    },
]

_RULES_BY_ID = {r["rule_id"]: r for r in RULE_CATALOGUE}


class ExplainableRuleEngine:
    """Deterministic rule evaluation engine with bounded per-tenant state."""

    def __init__(self, window_seconds: int = 300) -> None:
        self.version = RULE_ENGINE_VERSION
        self.window_seconds = window_seconds
        self._auth_failures: dict[str, deque[datetime]] = {}
        self._sensitive_accesses: dict[str, deque[datetime]] = {}
        self._recent_exec_suspicious: dict[str, deque[datetime]] = {}
        self._recent_tenant_alerts: deque[tuple[datetime, str, str]] = deque(maxlen=100)

    def reset(self) -> None:
        self._auth_failures.clear()
        self._sensitive_accesses.clear()
        self._recent_exec_suspicious.clear()
        self._recent_tenant_alerts.clear()

    def get_catalogue(self) -> list[dict[str, Any]]:
        return list(RULE_CATALOGUE)

    def _prune(self, dq: deque[datetime], now: datetime) -> None:
        while dq and abs((now - dq[0]).total_seconds()) > self.window_seconds:
            dq.popleft()

    def evaluate(
        self,
        event: dict[str, Any],
        behavioral_result: Optional[dict[str, Any]] = None,
    ) -> dict[str, Any]:
        """Evaluate all deterministic rules against one normalized event.

        Returns matched rules (deduplicated by rule_id), aggregate severity hint,
        and version provenance.
        """
        tenant_id = str(event.get("tenant_id", "T001")).upper()
        rule_name = str(event.get("rule", ""))
        output = str(event.get("output", ""))
        output_fields = event.get("output_fields") or {}
        proc_name = str(output_fields.get("proc.name", event.get("process_name", "")))
        rport = str(output_fields.get("fd.rport", event.get("remote_port", "")))
        ev_type = str(event.get("event_type", "normal")).lower()
        priv_flag = bool(event.get("privilege_indicator", False))
        net_flag = bool(event.get("network_indicator", False))
        file_flag = bool(event.get("file_access_indicator", False))
        freq = int(event.get("event_frequency", event.get("frequency", 1)) or 1)
        ts = _parse_ts(event.get("timestamp"))

        combined_text = f"{rule_name} {output} {proc_name}".lower()
        is_explicit_benign = (
            ev_type == "normal"
            and not priv_flag
            and not file_flag
            and bool(_BENIGN_EXCLUSION_RE.search(rule_name))
            and not _is_failed_auth(combined_text)
        )

        auth_dq = self._auth_failures.setdefault(tenant_id, deque(maxlen=50))
        sens_dq = self._sensitive_accesses.setdefault(tenant_id, deque(maxlen=50))
        exec_dq = self._recent_exec_suspicious.setdefault(tenant_id, deque(maxlen=50))
        self._prune(auth_dq, ts)
        self._prune(sens_dq, ts)
        self._prune(exec_dq, ts)

        matches: list[dict[str, Any]] = []
        seen_ids: set[str] = set()

        def _add_match(
            rule_id: str,
            explanation: str,
            evidence: dict[str, Any],
            mitre_override: Optional[str] = None,
            severity_override: Optional[str] = None,
        ) -> None:
            if rule_id in seen_ids:
                return
            meta = _RULES_BY_ID[rule_id]
            seen_ids.add(rule_id)
            matches.append({
                "rule_id": rule_id,
                "version": meta["version"],
                "rule_name": meta["rule_name"],
                "description": meta["description"],
                "trigger_conditions": meta["trigger_conditions"],
                "severity_recommendation": severity_override or meta["severity_recommendation"],
                "confidence": meta["confidence"],
                "mitre_technique_id": mitre_override if mitre_override is not None else meta["mitre_technique_id"],
                "mitre_tactic": meta["mitre_tactic"],
                "explanation": explanation,
                "evidence": evidence,
            })

        # SHEN-R001: Repeated failed auth followed by success
        if _is_failed_auth(combined_text):
            auth_dq.append(ts)
            if len(auth_dq) >= 3:
                _add_match(
                    "SHEN-R001",
                    f"Detected {len(auth_dq)} failed authentication attempts on {tenant_id} within {self.window_seconds}s.",
                    {"tenant_id": tenant_id, "failed_auth_count": len(auth_dq), "rule": rule_name},
                    severity_override="medium",
                )
        elif _is_successful_auth(combined_text) and len(auth_dq) >= 2:
            _add_match(
                "SHEN-R001",
                f"Successful authentication on {tenant_id} occurred after {len(auth_dq)} recent failed attempts within {self.window_seconds}s.",
                {"tenant_id": tenant_id, "preceding_failures": len(auth_dq), "rule": rule_name},
            )

        # Skip remaining threat rules for explicitly routine normal ops telemetry
        if not is_explicit_benign:
            # SHEN-R002: Unexpected privilege escalation
            has_sudo = bool(_SUDO_RE.search(combined_text))
            has_setuid = bool(_SETUID_RE.search(combined_text))
            if has_sudo or has_setuid or (ev_type == "privilege" and priv_flag):
                mitre_id = "T1548.003" if has_sudo else ("T1548.001" if has_setuid else "T1548")
                _add_match(
                    "SHEN-R002",
                    f"Privilege elevation indicator triggered on {tenant_id} (process: '{proc_name or 'unspecified'}', rule: '{rule_name}').",
                    {
                        "tenant_id": tenant_id,
                        "process_name": proc_name or "unspecified",
                        "privilege_indicator": priv_flag,
                        "has_sudo": has_sudo,
                        "has_setuid": has_setuid,
                    },
                    mitre_override=mitre_id,
                )

            # SHEN-R003: Suspicious interactive shell or container admin execution
            has_admin_cmd = bool(_ADMIN_CONTAINER_RE.search(combined_text))
            has_shell = bool(_SHELL_PROC_RE.search(rule_name) or _SHELL_PROC_RE.search(proc_name))
            if has_admin_cmd or has_shell:
                exec_dq.append(ts)
                _add_match(
                    "SHEN-R003",
                    (
                        f"Container administration command executed on {tenant_id} ('{proc_name or rule_name}')."
                        if has_admin_cmd
                        else f"Interactive shell '{proc_name or 'shell'}' spawned inside workload on {tenant_id}."
                    ),
                    {
                        "tenant_id": tenant_id,
                        "process_name": proc_name or "unspecified",
                        "rule": rule_name,
                        "privilege_indicator": priv_flag,
                    },
                    mitre_override="T1609" if has_admin_cmd else "T1059.004",
                )

            # SHEN-R004 & SHEN-R006: Sensitive file access
            is_sensitive_file = bool(_SENSITIVE_FILE_RE.search(combined_text)) or (ev_type == "file" and file_flag)
            if is_sensitive_file:
                sens_dq.append(ts)
                has_unusual_ctx = bool(exec_dq) or priv_flag or (
                    behavioral_result is not None and behavioral_result.get("is_anomalous")
                )
                is_shadow = "shadow" in combined_text or "passwd" in combined_text
                if has_unusual_ctx or is_shadow or "untrusted" in combined_text:
                    _add_match(
                        "SHEN-R004",
                        f"Sensitive credential/system file access detected on {tenant_id} via '{proc_name or 'unspecified'}'.",
                        {
                            "tenant_id": tenant_id,
                            "process_name": proc_name or "unspecified",
                            "file_access_indicator": file_flag,
                            "rule": rule_name,
                        },
                        mitre_override="T1003.008" if is_shadow else "T1552.001",
                    )
                if len(sens_dq) >= 2:
                    _add_match(
                        "SHEN-R006",
                        f"Repeated sensitive resource access ({len(sens_dq)} events within {self.window_seconds}s) on {tenant_id}.",
                        {"tenant_id": tenant_id, "access_count_window": len(sens_dq), "rule": rule_name},
                    )

            # SHEN-R005: Suspicious outbound C2 or outbound after suspicious execution
            has_c2 = bool(_C2_RE.search(combined_text)) or rport in ("4444", "1337", "8888")
            if (net_flag or ev_type == "network") and (has_c2 or (len(exec_dq) > 0 and freq >= 3)):
                _add_match(
                    "SHEN-R005",
                    (
                        f"Outbound communication on {tenant_id} matches C2 / non-standard port indicators."
                        if has_c2
                        else f"Outbound network activity on {tenant_id} followed recent suspicious execution ({len(exec_dq)} prior event(s))."
                    ),
                    {
                        "tenant_id": tenant_id,
                        "process_name": proc_name or "unspecified",
                        "network_indicator": net_flag,
                        "remote_port": rport or None,
                        "prior_suspicious_exec_count": len(exec_dq),
                    },
                    mitre_override="T1571" if has_c2 else None,
                    severity_override="high" if has_c2 else "medium",
                )

            # SHEN-R007: Cryptominer / resource hijacking
            if _MINER_RE.search(combined_text):
                exec_dq.append(ts)
                _add_match(
                    "SHEN-R007",
                    f"Cryptomining / resource hijacking signature detected on {tenant_id} (process: '{proc_name or 'miner'}', freq: {freq}).",
                    {
                        "tenant_id": tenant_id,
                        "process_name": proc_name or "unspecified",
                        "event_frequency": freq,
                        "rule": rule_name,
                    },
                )

        # SHEN-R008: Unusual multi-tenant suspicious activity burst
        if matches:
            self._recent_tenant_alerts.append((ts, tenant_id, rule_name))
            recent_tenants = {
                tid for (ats, tid, _) in self._recent_tenant_alerts
                if abs((ts - ats).total_seconds()) <= self.window_seconds
            }
            if len(recent_tenants) >= 2:
                _add_match(
                    "SHEN-R008",
                    (
                        f"Suspicious rule-matched activity spanned {len(recent_tenants)} cloud tenants "
                        f"({', '.join(sorted(recent_tenants))}) within {self.window_seconds}s."
                    ),
                    {
                        "impacted_tenants": sorted(recent_tenants),
                        "window_seconds": self.window_seconds,
                    },
                )

        sev_rank = {"low": 1, "medium": 2, "high": 3, "critical": 4}
        highest_severity = None
        if matches:
            highest_severity = max(
                (m["severity_recommendation"] for m in matches),
                key=lambda s: sev_rank.get(s, 0),
            )

        return {
            "engine_version": self.version,
            "matched": len(matches) > 0,
            "match_count": len(matches),
            "matches": matches,
            "highest_severity": highest_severity,
            "rule_ids": [m["rule_id"] for m in matches],
        }


rule_engine = ExplainableRuleEngine()
