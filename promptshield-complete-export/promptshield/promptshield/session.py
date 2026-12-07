"""Layer 5: Multi-Turn Session Escalation Tracker.

Tracks decaying risk scores across turns for a given session_id so
slow-burn multi-turn probing and crescendo jailbreaks are detected.
"""

from __future__ import annotations

import math
import threading
import time
from dataclasses import dataclass
from typing import Dict, Optional

from .models import Finding, Severity, ThreatCategory


@dataclass
class _SessionState:
    decayed_risk: float = 0.0
    last_updated: float = 0.0
    turn_count: int = 0
    flagged_turns: int = 0


class SessionRiskTracker:
    """Thread-safe exponential-decay risk accumulator per session."""

    def __init__(self, half_life_sec: float = 600.0, escalation_threshold: float = 1.4) -> None:
        self.half_life_sec = max(10.0, half_life_sec)
        self.escalation_threshold = escalation_threshold
        self._lock = threading.Lock()
        self._sessions: Dict[str, _SessionState] = {}

    def record_and_evaluate(
        self,
        session_id: Optional[str],
        turn_risk: float,
        now: Optional[float] = None,
    ) -> tuple[float, Optional[Finding]]:
        """Update session risk with current turn_risk and emit a finding if escalating."""
        if not session_id:
            return turn_risk, None

        ts = now if now is not None else time.time()
        with self._lock:
            state = self._sessions.get(session_id)
            if state is None:
                state = _SessionState(decayed_risk=0.0, last_updated=ts)
                self._sessions[session_id] = state

            elapsed = max(0.0, ts - state.last_updated)
            decay = math.pow(0.5, elapsed / self.half_life_sec)
            state.decayed_risk = state.decayed_risk * decay + turn_risk
            state.last_updated = ts
            state.turn_count += 1
            if turn_risk >= 0.25:
                state.flagged_turns += 1

            cumulative = state.decayed_risk
            flagged = state.flagged_turns

        finding: Optional[Finding] = None
        if cumulative >= self.escalation_threshold and flagged >= 2:
            finding = Finding(
                layer="L5:session_tracker",
                category=ThreatCategory.MULTI_TURN_ESCALATION,
                severity=Severity.HIGH,
                score=min(0.92, 0.55 + (cumulative - self.escalation_threshold) * 0.35),
                title="Multi-Turn Adversarial Escalation Detected",
                description=(
                    f"Session '{session_id}' accumulated risk {cumulative:.2f} "
                    f"across {flagged} suspicious turns."
                ),
                evidence=f"cumulative_risk={cumulative:.2f}, flagged_turns={flagged}",
                rule_id="SES-001",
                source_view="session",
            )

        return cumulative, finding

    def reset(self, session_id: Optional[str] = None) -> None:
        with self._lock:
            if session_id is None:
                self._sessions.clear()
            else:
                self._sessions.pop(session_id, None)
