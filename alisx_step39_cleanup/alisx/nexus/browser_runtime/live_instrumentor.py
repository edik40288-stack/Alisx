from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

from .preload_hook import build_preload_hook


@dataclass(frozen=True)
class LiveInstrumentationPlan:
    mode: str
    install_points: tuple[str, ...]
    preload_script_sha256: str
    preload_script: str
    export_expression: str
    expected_event_types: tuple[str, ...]
    required_capture_fields: tuple[str, ...]
    guarantees: tuple[str, ...]
    notes: tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def build_live_instrumentation_plan() -> LiveInstrumentationPlan:
    hook = build_preload_hook()
    return LiveInstrumentationPlan(
        mode="live_preload_observation",
        install_points=("browser_context.add_init_script", "page.add_init_script", "CDP Page.addScriptToEvaluateOnNewDocument"),
        preload_script_sha256=hook.script_sha256,
        preload_script=hook.script,
        export_expression=hook.export_expression,
        expected_event_types=(
            "frontend_runtime_ready",
            "fetch", "fetch_response", "xhr_open", "xhr_response",
            "websocket_open", "websocket_message",
            "postmessage_send", "postmessage_receive", "postmessage_listener",
            "storage_set", "storage_remove", "cookie_read", "cookie_write",
            "service_workers", "service_worker_register", "route",
        ),
        required_capture_fields=("url", "ts", "type", "data"),
        guarantees=hook.guarantees,
        notes=(
            "Browser ownership remains in existing browser_agent/dual_browser layers.",
            "This layer provides one canonical pre-load hook and event schema; do not implement parallel runtime hooks elsewhere.",
        ),
    )
