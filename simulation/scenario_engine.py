"""SHEN Scenario Engine.

Executes structured attack scenarios and coordinated multi-cloud campaigns.
"""
from __future__ import annotations
from typing import Any
import random

from simulation.event_generator import generate_event, ATTACK_TEMPLATES


class ScenarioEngine:
    _TENANT_ROTATION = ("T001", "T002", "T003")

    def __init__(self) -> None:
        self.step_index = 0
        self.coordinated_signature = "process:shell:critical"
        self._campaign_template = ATTACK_TEMPLATES[0]  # Terminal shell in container (bash)

    def reset(self) -> None:
        self.step_index = 0
        self._campaign_template = ATTACK_TEMPLATES[0]

    def next_event(self, mode: str) -> dict[str, Any]:
        """Produce the next realistic event according to scenario progression."""
        self.step_index += 1

        if mode == "normal_operations":
            # Round-robin AWS (T001), Azure (T002), and GCP (T003) so all clouds see normal activity
            tenant_id = self._TENANT_ROTATION[(self.step_index - 1) % len(self._TENANT_ROTATION)]
            return generate_event(
                mode="normal_operations",
                tenant_override=tenant_id,
                force_suspicious=False,
            )

        # Rotate coordinated campaign template every 6 steps so multiple distinct incidents can emerge
        cycle = (self.step_index - 1) // 6
        phase = self.step_index % 6
        if phase == 3:
            # Select consistent template for this cross-cloud campaign across AWS -> Azure -> GCP
            self._campaign_template = ATTACK_TEMPLATES[cycle % len(ATTACK_TEMPLATES)]
            return generate_event(
                mode="attack_simulation",
                tenant_override="T001",
                force_suspicious=True,
                template_override=self._campaign_template,
            )
        elif phase == 4:
            return generate_event(
                mode="attack_simulation",
                tenant_override="T002",
                force_suspicious=True,
                template_override=self._campaign_template,
            )
        elif phase == 5:
            return generate_event(
                mode="attack_simulation",
                tenant_override="T003",
                force_suspicious=True,
                template_override=self._campaign_template,
            )
        else:
            return generate_event(mode="attack_simulation")


scenario_engine = ScenarioEngine()
