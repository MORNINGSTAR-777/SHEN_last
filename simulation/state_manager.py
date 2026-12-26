"""SHEN Simulation State Manager."""
from __future__ import annotations
import threading
from datetime import datetime, timezone
from typing import Any, Optional


WORKFLOW_STEPS = {
    0: "Idle — Ready to Simulate",
    1: "Initialization",
    2: "Live Cloud Activity",
    3: "AI Threat Detection",
    4: "Cross-Cloud Intelligence",
    5: "Security Response",
    6: "Final Security Report",
}


SCENARIO_LABELS = {
    "normal_operations": "NORMAL OPS",
    "attack_simulation": "ATTACK CAMPAIGN",
}


class SimulationStateManager:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.session_id: Optional[str] = None
        self.mode: str = "normal_operations"
        self.status: str = "idle"  # idle, initializing, running, paused, stopping, completed, failed
        self.speed: float = 1.0     # 0.25 .. 4.0
        self.started_at: Optional[str] = None
        self.ended_at: Optional[str] = None
        self.max_events: int = 18
        self.total_events: int = 0
        self.normal_events: int = 0
        self.suspicious_events: int = 0
        self.incidents_count: int = 0
        self.workflow_step: int = 0
        self.active_tenant: Optional[str] = None
        self.fl_status: str = "idle"
        self.last_error: Optional[str] = None

    def start(self, session_id: str, mode: str, speed: float = 1.0, max_events: int = 18) -> None:
        with self._lock:
            self.session_id = session_id
            self.mode = mode
            self.speed = max(0.25, min(4.0, float(speed)))
            self.status = "initializing"
            self.started_at = datetime.now(timezone.utc).isoformat()
            self.ended_at = None
            self.max_events = max_events
            self.total_events = 0
            self.normal_events = 0
            self.suspicious_events = 0
            self.incidents_count = 0
            self.workflow_step = 1
            self.active_tenant = None
            self.fl_status = "idle"
            self.last_error = None

    def set_running(self) -> None:
        with self._lock:
            self.status = "running"

    def set_workflow_step(self, step: int, active_tenant: Optional[str] = None) -> None:
        with self._lock:
            self.workflow_step = max(0, min(6, int(step)))
            if active_tenant is not None:
                self.active_tenant = active_tenant

    def set_fl_status(self, fl_status: str) -> None:
        with self._lock:
            self.fl_status = fl_status

    def set_failed(self, error_msg: str) -> None:
        with self._lock:
            self.status = "failed"
            self.ended_at = datetime.now(timezone.utc).isoformat()
            self.last_error = error_msg

    def pause(self) -> None:
        with self._lock:
            if self.status == "running":
                self.status = "paused"

    def resume(self) -> None:
        with self._lock:
            if self.status == "paused":
                self.status = "running"

    def stop(self) -> None:
        with self._lock:
            self.status = "completed"
            self.ended_at = datetime.now(timezone.utc).isoformat()
            self.workflow_step = 6
            self.active_tenant = None

    def reset(self) -> None:
        with self._lock:
            self.session_id = None
            self.status = "idle"
            self.started_at = None
            self.ended_at = None
            self.total_events = 0
            self.normal_events = 0
            self.suspicious_events = 0
            self.incidents_count = 0
            self.workflow_step = 0
            self.active_tenant = None
            self.fl_status = "idle"
            self.last_error = None

    def set_speed(self, speed: float) -> None:
        with self._lock:
            self.speed = max(0.25, min(4.0, float(speed)))

    def record_event(self, is_suspicious: bool) -> None:
        with self._lock:
            self.total_events += 1
            if is_suspicious:
                self.suspicious_events += 1
            else:
                self.normal_events += 1

    def increment_incident(self) -> None:
        with self._lock:
            self.incidents_count += 1

    def get_state(self) -> dict[str, Any]:
        with self._lock:
            progress = 0
            if self.max_events > 0:
                progress = min(100, round((self.total_events / self.max_events) * 100))
            if self.status == "completed":
                progress = 100
            return {
                "session_id": self.session_id,
                "mode": self.mode,
                "scenario_label": SCENARIO_LABELS.get(self.mode, self.mode.upper()),
                "status": self.status,
                "speed": self.speed,
                "started_at": self.started_at,
                "ended_at": self.ended_at,
                "max_events": self.max_events,
                "progress_pct": progress,
                "workflow_step": self.workflow_step,
                "workflow_label": WORKFLOW_STEPS.get(self.workflow_step, "Idle"),
                "active_tenant": self.active_tenant,
                "fl_status": self.fl_status,
                "last_error": self.last_error,
                "total_events": self.total_events,
                "normal_events": self.normal_events,
                "suspicious_events": self.suspicious_events,
                "incidents_count": self.incidents_count,
            }


state_manager = SimulationStateManager()
