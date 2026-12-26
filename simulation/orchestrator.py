"""SHEN Master Simulation Orchestrator.

Coordinates the streamlined 6-step multi-cloud cybersecurity simulation:
1. Initialization — session, tenants (AWS T001, Azure T002, GCP T003), counters, state
2. Live Cloud Activity — realistic normal and suspicious event generation
3. AI Threat Detection — ThreatMLP inference, probabilities, risk & explainability
4. Cross-Cloud Intelligence — signature correlation, incident creation, attack graph
5. Security Response — composite risk & approval-gated Calico policy proposals
6. Final Security Report — cloud breakdown, FL metrics (when available), assessment

Runs blocking pipeline & FedAvg steps in executor threads so FastAPI remains responsive.
"""
from __future__ import annotations
import asyncio
import logging
from datetime import datetime, timezone
from typing import Any, Optional
import uuid

from simulation.state_manager import state_manager, SCENARIO_LABELS
from simulation.websocket_manager import ws_manager
from simulation.scenario_engine import scenario_engine
from simulation.timeline import timeline
from simulation.tenant_simulator import TenantSimulator
from monitoring.collector import process_event_pipeline, _recent_events_window
from intelligence.attack_graph import attack_graph_engine
from intelligence.cross_tenant import cross_tenant_coordinator
from intelligence.behavioral_engine import behavioral_engine
from intelligence.rule_engine import rule_engine
from database.db import (
    get_stats,
    save_simulation_session,
    reset_simulation_state,
    get_federated_rounds,
    get_incidents,
    get_alerts,
    get_response_actions,
)

logger = logging.getLogger("shen.orchestrator")


class SimulationOrchestrator:
    def __init__(self) -> None:
        self._task: Optional[asyncio.Task] = None
        self._lifecycle_lock = asyncio.Lock()
        self.tenants = {
            "T001": TenantSimulator("T001", "AWS Cloud", "tenant-aws", "aws-simulated"),
            "T002": TenantSimulator("T002", "Azure Cloud", "tenant-azure", "azure-simulated"),
            "T003": TenantSimulator("T003", "Google Cloud", "tenant-gcp", "gcp-simulated"),
        }
        self.federated_interval = 9
        self._last_report: Optional[dict[str, Any]] = None

    async def _cancel_active_task(self) -> None:
        task = self._task
        self._task = None
        if task and not task.done():
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass
            except Exception as exc:
                logger.warning("Previous simulation task exited with error: %s", exc)

    async def start(
        self,
        mode: str = "normal_operations",
        speed: float = 1.0,
        max_events: int = 18,
        federated_interval: int = 9,
    ) -> dict[str, Any]:
        """Start a new streamlined autonomous simulation session."""
        async with self._lifecycle_lock:
            # Ensure no competing background tasks exist
            await self._cancel_active_task()

            valid_mode = mode if mode in ("normal_operations", "attack_simulation") else "normal_operations"
            scenario_label = SCENARIO_LABELS[valid_mode]
            session_id = f"sim-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:4]}"
            self.federated_interval = max(5, min(50, int(federated_interval)))
            self._last_report = None

            # STEP 1: INITIALIZATION
            state_manager.start(session_id, valid_mode, speed=speed, max_events=max_events)
            timeline.clear()
            scenario_engine.reset()
            for t in self.tenants.values():
                t.reset()
            loop = asyncio.get_running_loop()
            await loop.run_in_executor(None, reset_simulation_state)
            attack_graph_engine.reset()
            cross_tenant_coordinator.recent_events.clear()
            behavioral_engine.reset()
            rule_engine.reset()
            _recent_events_window.clear()

            timeline.record(
                milestone_type="simulation_start",
                title="Step 1 — Initialization Complete",
                description=(
                    f"Session {session_id} initialized for AWS (T001), Azure (T002), and GCP (T003). "
                    f"Scenario: {scenario_label} · Speed: {speed}x · Target: {max_events} events."
                ),
                tenant_id="GLOBAL",
                severity="info",
            )

            await ws_manager.broadcast("simulation_started", {
                "session_id": session_id,
                "mode": valid_mode,
                "scenario_label": scenario_label,
                "speed": state_manager.speed,
                "max_events": max_events,
                "started_at": state_manager.started_at,
                "state": state_manager.get_state(),
                "timeline_item": timeline.get_all()[0],
            })

            # Transition cleanly to running
            state_manager.set_running()
            self._task = asyncio.create_task(self._run_loop(max_events))
            return state_manager.get_state()

    async def pause(self) -> dict[str, Any]:
        async with self._lifecycle_lock:
            state_manager.pause()
            item = timeline.record(
                "simulation_pause",
                "Simulation Paused",
                "Event generation paused by operator.",
                severity="warning",
            )
            await ws_manager.broadcast("simulation_paused", {
                "state": state_manager.get_state(),
                "timeline_item": item,
            })
            return state_manager.get_state()

    async def resume(self) -> dict[str, Any]:
        async with self._lifecycle_lock:
            state_manager.resume()
            item = timeline.record(
                "simulation_resume",
                "Simulation Resumed",
                "Event generation resumed.",
                severity="info",
            )
            await ws_manager.broadcast("simulation_resumed", {
                "state": state_manager.get_state(),
                "timeline_item": item,
            })
            return state_manager.get_state()

    async def stop(self) -> dict[str, Any]:
        async with self._lifecycle_lock:
            current_task = asyncio.current_task()
            # Only cancel if called externally (not from inside _run_loop itself)
            if self._task is not current_task:
                await self._cancel_active_task()
            else:
                self._task = None
            return await self._finalize_locked()

    async def _finalize_locked(self) -> dict[str, Any]:
        """Finalize session, compile Step 6 security report, persist, and broadcast."""
        if state_manager.status == "idle":
            return state_manager.get_state()

        state_manager.stop()
        report = self.generate_report()
        self._last_report = report

        try:
            loop = asyncio.get_running_loop()
            await loop.run_in_executor(
                None,
                lambda: save_simulation_session(
                    session_id=state_manager.session_id or "sim-unknown",
                    mode=state_manager.mode,
                    status="completed",
                    speed=state_manager.speed,
                    started_at=state_manager.started_at,
                    ended_at=state_manager.ended_at,
                    total_events=state_manager.total_events,
                    normal_events=state_manager.normal_events,
                    suspicious_events=state_manager.suspicious_events,
                    incidents_count=state_manager.incidents_count,
                    final_report=report,
                ),
            )
        except Exception as exc:
            logger.warning("Failed persisting simulation session: %s", exc)

        item = timeline.record(
            "simulation_stop",
            "Step 6 — Final Security Report Compiled",
            (
                f"Processed {report['total_events']} events ({report['normal_events']} normal, "
                f"{report['suspicious_events']} suspicious), {report['total_incidents']} incidents."
            ),
            severity="info",
        )
        current_stats = await loop.run_in_executor(None, get_stats)
        await ws_manager.broadcast("simulation_completed", {
            "state": state_manager.get_state(),
            "report": report,
            "stats": current_stats,
            "timeline_item": item,
        })
        return state_manager.get_state()

    async def reset(self) -> dict[str, Any]:
        async with self._lifecycle_lock:
            await self._cancel_active_task()
            state_manager.reset()
            scenario_engine.reset()
            self._last_report = None
            for t in self.tenants.values():
                t.reset()
            loop = asyncio.get_running_loop()
            await loop.run_in_executor(None, reset_simulation_state)
            attack_graph_engine.reset()
            cross_tenant_coordinator.recent_events.clear()
            behavioral_engine.reset()
            rule_engine.reset()
            _recent_events_window.clear()
            timeline.clear()
            current_stats = await loop.run_in_executor(None, get_stats)
            await ws_manager.broadcast("simulation_reset", {
                "state": state_manager.get_state(),
                "stats": current_stats,
            })
            return state_manager.get_state()

    async def set_speed(self, speed: float) -> dict[str, Any]:
        state_manager.set_speed(speed)
        await ws_manager.broadcast("simulation_speed_changed", {
            "speed": state_manager.speed,
            "state": state_manager.get_state(),
        })
        return state_manager.get_state()

    async def _run_loop(self, max_events: int) -> None:
        """Streamlined, non-blocking event simulation loop."""
        loop = asyncio.get_running_loop()
        try:
            # Brief visible initialization beat before first event
            await asyncio.sleep(0.12)

            while state_manager.status in ("running", "paused") and state_manager.total_events < max_events:
                if state_manager.status == "paused":
                    await asyncio.sleep(0.25)
                    continue

                # STEP 2: LIVE CLOUD ACTIVITY
                current_mode = state_manager.mode
                current_scenario_label = SCENARIO_LABELS.get(current_mode, current_mode.upper())
                event_payload = scenario_engine.next_event(current_mode)
                event_payload["scenario_mode"] = current_mode
                tenant_id = event_payload.get("tenant_id", "T001")
                tenant = self.tenants.get(tenant_id)
                state_manager.set_workflow_step(2, active_tenant=tenant_id)

                await ws_manager.broadcast("cloud_request_generated", {
                    "tenant_id": tenant_id,
                    "mode": current_mode,
                    "scenario_label": current_scenario_label,
                    "event": event_payload,
                    "timestamp": event_payload["timestamp"],
                    "workflow_step": 2,
                    "state": state_manager.get_state(),
                })

                # Snappy, speed-scaled delay (0.7s total per event at 1.0x, 0.175s at 4.0x)
                event_interval = 0.72 / max(0.25, state_manager.speed)
                await asyncio.sleep(event_interval * 0.35)

                if state_manager.status == "paused":
                    continue
                if state_manager.status not in ("running",):
                    break

                # STEP 3: AI THREAT DETECTION (run in worker thread to keep event loop fast)
                state_manager.set_workflow_step(3, active_tenant=tenant_id)
                result = await loop.run_in_executor(None, process_event_pipeline, event_payload)
                is_suspicious = bool(result["is_suspicious"])

                if tenant:
                    tenant.record_event(is_suspicious)
                state_manager.record_event(is_suspicious)

                # Determine highest relevant workflow step reached by this event
                inc_info = result.get("incident_info")
                enforcement = result.get("enforcement")
                if enforcement and enforcement.get("requires_approval"):
                    state_manager.set_workflow_step(5, active_tenant=tenant_id)
                elif inc_info:
                    state_manager.set_workflow_step(4, active_tenant=tenant_id)

                # Broadcast detection completion with authoritative backend state + stats
                current_stats = await loop.run_in_executor(None, get_stats)
                tl_item = None
                if is_suspicious:
                    tl_item = timeline.record(
                        milestone_type="threat_detected",
                        title=f"Threat Flagged — {result['rule']}",
                        description=(
                            f"{tenant_id} · {result['predicted_class']} ({result['ml_confidence']:.1f}% conf) · "
                            f"Risk {result['risk_score']}/100 [{result['risk_level'].upper()}]"
                        ),
                        tenant_id=tenant_id,
                        severity="error" if result["risk_level"] == "high" else "warning",
                    )

                await ws_manager.broadcast("detection_completed", {
                    "tenant_id": tenant_id,
                    "mode": current_mode,
                    "scenario_label": current_scenario_label,
                    "result": result,
                    "tenant_state": tenant.get_state() if tenant else {},
                    "stats": current_stats,
                    "state": state_manager.get_state(),
                    "timeline_item": tl_item,
                })

                # Compact combined intel/graph event signal
                if result.get("threat_intel"):
                    await ws_manager.broadcast("threat_intelligence_updated", {
                        "event_id": result.get("event_id"),
                        "tenant_id": tenant_id,
                        "threat_intel": result["threat_intel"],
                        "timestamp": result.get("timestamp"),
                        "rule": result.get("rule"),
                    })

                await ws_manager.broadcast("attack_graph_updated", {
                    "event_id": result.get("event_id"),
                    "tenant_id": tenant_id,
                    "total_nodes": len(attack_graph_engine.nodes),
                    "total_edges": len(attack_graph_engine.edges),
                })

                # STEP 4: CROSS-CLOUD INTELLIGENCE
                if inc_info:
                    if inc_info.get("is_new", True):
                        state_manager.increment_incident()
                    inc_tl = timeline.record(
                        milestone_type="cross_cloud_incident",
                        title=(
                            f"Step 4 — Cross-Cloud Incident #{inc_info['incident_id']}"
                            if inc_info.get("is_new", True)
                            else f"Incident #{inc_info['incident_id']} Updated"
                        ),
                        description=(
                            f"Matching signature '{inc_info['signature']}' across "
                            f"{', '.join(inc_info['tenant_ids'])}"
                        ),
                        tenant_id="MULTI-CLOUD",
                        severity="critical",
                    )
                    await ws_manager.broadcast("incident_created", {
                        "incident": inc_info,
                        "incidents_count": state_manager.incidents_count,
                        "state": state_manager.get_state(),
                        "timeline_item": inc_tl,
                    })
                    await ws_manager.broadcast("incident_investigation_updated", {
                        "incident_id": inc_info.get("incident_id"),
                        "signature": inc_info.get("signature"),
                        "tenant_ids": inc_info.get("tenant_ids"),
                        "severity": inc_info.get("severity"),
                        "event_ids": inc_info.get("event_ids"),
                    })

                # STEP 5: SECURITY RESPONSE (approval-gated proposal notification)
                if enforcement and enforcement.get("requires_approval"):
                    resp_tl = timeline.record(
                        milestone_type="security_response",
                        title=f"Step 5 — Policy Approval Pending ({tenant_id})",
                        description=(
                            f"Proposed '{enforcement['action']}' for Alert #{enforcement['alert_id']} "
                            f"(requires administrator review)."
                        ),
                        tenant_id=tenant_id,
                        severity="warning",
                    )
                    await ws_manager.broadcast("security_action_proposed", {
                        "action": enforcement,
                        "timeline_item": resp_tl,
                    })

                # Efficient Federated Learning round at configured interval (never blocks event loop)
                if state_manager.total_events > 0 and state_manager.total_events % self.federated_interval == 0:
                    await self._run_fl_round_async(loop)

                await asyncio.sleep(event_interval * 0.65)

            # STEP 6: AUTO-COMPLETE WHEN MAX EVENTS REACHED
            if state_manager.status == "running":
                async with self._lifecycle_lock:
                    self._task = None
                    await self._finalize_locked()

        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.error("Error in simulation loop: %s", exc, exc_info=True)
            state_manager.set_failed(str(exc))
            await ws_manager.broadcast("simulation_failed", {
                "error": str(exc),
                "state": state_manager.get_state(),
            })

    async def _run_fl_round_async(self, loop: asyncio.AbstractEventLoop) -> None:
        """Execute one FedAvg round cleanly in a background thread without fabricating metrics."""
        state_manager.set_fl_status("training")
        existing = await loop.run_in_executor(None, get_federated_rounds)
        next_round = (existing[-1]["round_id"] + 1) if existing else 1

        start_item = timeline.record(
            milestone_type="fl_round",
            title=f"Federated Learning Round {next_round}",
            description="Running local tenant training & weighted FedAvg (weights only, raw data stays local).",
            tenant_id="GLOBAL",
            severity="info",
        )
        await ws_manager.broadcast("federated_round_started", {
            "round_id": next_round,
            "timeline_item": start_item,
        })

        try:
            def _exec_fl() -> dict[str, Any]:
                from federated_learning.simulator import run_federated_simulation
                return run_federated_simulation(
                    rounds=1,
                    local_epochs=1,
                    start_round=next_round,
                    include_baseline=False,
                )

            fl_res = await loop.run_in_executor(None, _exec_fl)
            if fl_res.get("status") == "completed" and fl_res.get("final_federated"):
                latest_fl = fl_res["final_federated"]
                state_manager.set_fl_status("completed")
                await ws_manager.broadcast("federated_round_completed", {
                    "round_id": latest_fl["round_id"],
                    "participating_clients": latest_fl.get("participating_clients", 3),
                    "accuracy": latest_fl["accuracy"],
                    "f1": latest_fl["f1"],
                    "loss": latest_fl["loss"],
                    "data_source": fl_res.get("data_source"),
                })
            else:
                state_manager.set_fl_status("skipped")
                await ws_manager.broadcast("federated_round_skipped", {
                    "round_id": next_round,
                    "reason": fl_res.get("message", "Insufficient tenant data for a genuine FedAvg round."),
                })
        except Exception as exc:
            state_manager.set_fl_status("error")
            logger.warning("FL round %s failed gracefully: %s", next_round, exc)
            await ws_manager.broadcast("federated_round_skipped", {
                "round_id": next_round,
                "reason": str(exc),
            })

    def generate_report(self) -> dict[str, Any]:
        """Compile a truthful final security audit report from real backend state & DB."""
        stats = get_stats()
        alerts = get_alerts(limit=100)
        incidents = get_incidents(limit=25)
        fl_rounds = get_federated_rounds()
        actions = get_response_actions(limit=100)

        # Build cloud breakdown from DB tenant rows (falling back to runtime counters if empty)
        db_tenants = {t["tenant_id"]: t for t in stats.get("tenants", [])}
        cloud_breakdown: dict[str, dict[str, Any]] = {}
        for tid, t in self.tenants.items():
            db_t = db_tenants.get(tid, {})
            req_count = max(t.requests_processed, int(db_t.get("requests_processed") or 0))
            norm_count = max(t.normal_events, int(db_t.get("normal_events") or 0))
            susp_count = max(t.suspicious_events, int(db_t.get("suspicious_events") or 0))
            cloud_breakdown[tid] = {
                "name": t.name,
                "requests_processed": req_count,
                "normal_events": norm_count,
                "suspicious_events": susp_count,
                "threat_ratio": round(susp_count / max(1, req_count) * 100, 1) if req_count > 0 else 0.0,
            }

        total_events = max(state_manager.total_events, int(stats.get("total_events") or 0))
        suspicious_events = max(state_manager.suspicious_events, int(stats.get("suspicious_events") or 0))
        normal_events = max(0, total_events - suspicious_events)
        pending_actions = sum(1 for a in actions if a.get("status") == "pending")
        approved_actions = sum(1 for a in actions if a.get("status") == "approved")

        risk_level = stats.get("current_risk_level", "low").upper()
        if len(incidents) > 0:
            assessment = (
                f"Elevated multi-cloud exposure: {len(incidents)} correlated incident(s) detected across tenant "
                f"boundaries with {pending_actions} policy action(s) awaiting administrator approval."
            )
            recommendation = (
                "Review and approve pending Calico NetworkPolicy isolation actions for affected namespaces. "
                "Investigate correlated signatures in the Attack Graph and Threat Intelligence views."
            )
        elif suspicious_events > 0:
            assessment = (
                f"Moderate isolated threat activity: {suspicious_events} suspicious event(s) flagged out of "
                f"{total_events} total events, with no cross-cloud coordinated campaigns confirmed."
            )
            recommendation = (
                "Audit flagged alerts and inspect feature attributions in AI Detection. "
                "Maintain monitoring posture and verify egress restriction proposals."
            )
        elif total_events > 0:
            assessment = f"Nominal operations: all {total_events} processed event(s) remained within benign baseline."
            recommendation = "Continue routine multi-cloud runtime monitoring and periodic federated retraining."
        else:
            assessment = "No simulation telemetry has been processed yet."
            recommendation = "Start a simulation to generate telemetry, evaluate detection performance, and compile a report."

        latest_fl = fl_rounds[-1] if fl_rounds else None

        return {
            "session_id": state_manager.session_id,
            "mode": state_manager.mode,
            "scenario_label": SCENARIO_LABELS.get(state_manager.mode, state_manager.mode.upper()),
            "status": state_manager.status,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "duration_events": total_events,
            "total_events": total_events,
            "normal_events": normal_events,
            "suspicious_events": suspicious_events,
            "suspicious_percentage": round(suspicious_events / max(1, total_events) * 100, 1) if total_events > 0 else 0.0,
            "cloud_breakdown": cloud_breakdown,
            "total_incidents": len(incidents),
            "recent_incidents": incidents[:5],
            "total_alerts": len(alerts),
            "pending_approvals": pending_actions,
            "approved_quarantines": approved_actions,
            "federated_rounds_completed": len(fl_rounds),
            "latest_model_accuracy": latest_fl["global_accuracy"] if latest_fl else None,
            "latest_model_f1": latest_fl["global_f1"] if latest_fl else None,
            "latest_model_loss": latest_fl["global_loss"] if latest_fl else None,
            "avg_risk_score": stats.get("avg_risk_score", 0.0),
            "overall_threat_level": risk_level,
            "security_assessment": assessment,
            "recommendation": recommendation,
        }


orchestrator = SimulationOrchestrator()
