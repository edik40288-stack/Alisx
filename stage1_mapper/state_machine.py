from __future__ import annotations

from dataclasses import dataclass, field

from .models import AuthStatus, utc_now_iso


ALLOWED_TRANSITIONS: dict[AuthStatus, set[AuthStatus]] = {
    "ATTACHING": {"LISTENING", "FAILED"},
    "LISTENING": {"AUTH_MARKER_SEEN", "FAILED"},
    "AUTH_MARKER_SEEN": {"SNAPSHOTTING", "FAILED"},
    "SNAPSHOTTING": {"DETACHED", "FAILED"},
    "DETACHED": set(),
    "FAILED": set(),
}


@dataclass(slots=True)
class StateEvent:
    from_state: AuthStatus
    to_state: AuthStatus
    reason: str
    timestamp: str = field(default_factory=utc_now_iso)


@dataclass(slots=True)
class Stage1StateMachine:
    state: AuthStatus = "ATTACHING"
    history: list[StateEvent] = field(default_factory=list)

    def transition(self, to_state: AuthStatus, reason: str) -> None:
        if to_state not in ALLOWED_TRANSITIONS[self.state]:
            raise ValueError(f"illegal transition {self.state} -> {to_state}")
        self.history.append(StateEvent(self.state, to_state, reason))
        self.state = to_state
