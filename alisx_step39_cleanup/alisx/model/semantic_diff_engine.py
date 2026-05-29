from __future__ import annotations

"""Semantic diff extraction for captured pages/API responses.

The engine ignores volatile technical noise and extracts capability-relevant UI
and API signals. It never confirms a finding by itself.
"""

import json
import re
from dataclasses import dataclass, field
from typing import Any

from alisx.core.noise_control import is_nonce_only_diff, normalize_for_diff

FORM_RE = re.compile(r"<form\b[\s\S]*?</form>", re.I)
BUTTON_RE = re.compile(r"<button\b([^>]*)>([\s\S]*?)</button>", re.I)
INPUT_RE = re.compile(r"<input\b([^>]*)>", re.I)
ENDPOINT_RE = re.compile(r"(?:(?:https?://[^\"'\s<>]+)|(?:/api/[^\"'\s<>]+)|(?:/graphql\b[^\"'\s<>]*))", re.I)
FLAG_RE = re.compile(r"(?i)(feature[_-]flag|flag|enabled|disabled|beta|can[A-Z][A-Za-z0-9_]+)[:=]\s*[\"']?([A-Za-z0-9_.-]+)")
OWNER_RE = re.compile(r"(?i)(owner|user|account|wallet|tenant|org|profile)[_-]?id[\"'\s:=]+([A-Za-z0-9_.:-]+)")
STATE_RE = re.compile(r"(?i)(withdraw|approve|submit|verify|export|delete|reset|transfer|kyc|enable|disable)")


@dataclass(frozen=True)
class SemanticDiff:
    forms: list[dict[str, Any]] = field(default_factory=list)
    buttons: list[dict[str, Any]] = field(default_factory=list)
    disabled_enabled_states: list[dict[str, Any]] = field(default_factory=list)
    hidden_inputs: list[dict[str, Any]] = field(default_factory=list)
    api_endpoint_references: list[str] = field(default_factory=list)
    feature_flags: list[str] = field(default_factory=list)
    new_capability_visible: list[str] = field(default_factory=list)
    foreign_owner_marker_visible: bool = False
    owner_markers: list[str] = field(default_factory=list)
    state_transition_available: bool = False
    only_nonce_diff: bool = False
    normalized_equal: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "forms": list(self.forms),
            "buttons": list(self.buttons),
            "disabled_enabled_states": list(self.disabled_enabled_states),
            "hidden_inputs": list(self.hidden_inputs),
            "api_endpoint_references": list(self.api_endpoint_references),
            "feature_flags": list(self.feature_flags),
            "new_capability_visible": list(self.new_capability_visible),
            "foreign_owner_marker_visible": self.foreign_owner_marker_visible,
            "owner_markers": list(self.owner_markers),
            "state_transition_available": self.state_transition_available,
            "only_nonce_diff": self.only_nonce_diff,
            "normalized_equal": self.normalized_equal,
        }


class SemanticDiffEngine:
    def diff(self, before: Any, after: Any, *, expected_owner_markers: list[str] | None = None, foreign_owner_markers: list[str] | None = None) -> SemanticDiff:
        before_text = _to_text(before)
        after_text = _to_text(after)
        only_nonce = is_nonce_only_diff(before_text, after_text)
        normalized_equal = normalize_for_diff(before_text) == normalize_for_diff(after_text)
        forms = _forms(after_text)
        buttons = _buttons(after_text)
        hidden = _hidden_inputs(after_text)
        endpoints = sorted(set(ENDPOINT_RE.findall(after_text)))
        flags = sorted({m.group(2) for m in FLAG_RE.finditer(after_text)})
        owner_markers = sorted({m.group(2) for m in OWNER_RE.finditer(after_text)})
        expected = set(expected_owner_markers or [])
        foreign = set(foreign_owner_markers or [])
        foreign_visible = bool((foreign and set(owner_markers) & foreign) or (expected and owner_markers and not set(owner_markers) <= expected))
        caps = _capability_labels(after_text, buttons, endpoints)
        states = _disabled_enabled(before_text, after_text)
        transition_available = bool(STATE_RE.search(after_text) and any(not b.get("disabled") for b in buttons))
        return SemanticDiff(forms, buttons, states, hidden, endpoints, flags, caps, foreign_visible, owner_markers, transition_available, only_nonce, normalized_equal)


def semantic_diff(before: Any, after: Any, **kwargs: Any) -> dict[str, Any]:
    return SemanticDiffEngine().diff(before, after, **kwargs).to_dict()


def _to_text(value: Any) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    if isinstance(value, str):
        return value
    return json.dumps(value, sort_keys=True, ensure_ascii=False, default=str)


def _attrs(raw: str) -> dict[str, str | bool]:
    attrs: dict[str, str | bool] = {}
    for match in re.finditer(r"([a-zA-Z_:][-\w:.]*)(?:\s*=\s*(['\"])(.*?)\2)?", raw):
        key = match.group(1)
        val = match.group(3)
        attrs[key.lower()] = val if val is not None else True
    return attrs


def _forms(text: str) -> list[dict[str, Any]]:
    out = []
    for match in FORM_RE.finditer(text):
        fragment = match.group(0)
        action = re.search(r"action=['\"]([^'\"]+)['\"]", fragment, re.I)
        method = re.search(r"method=['\"]([^'\"]+)['\"]", fragment, re.I)
        out.append({"action": action.group(1) if action else "", "method": (method.group(1) if method else "GET").upper(), "hidden_inputs": _hidden_inputs(fragment)})
    return out


def _buttons(text: str) -> list[dict[str, Any]]:
    out = []
    for raw_attrs, label in BUTTON_RE.findall(text):
        attrs = _attrs(raw_attrs)
        clean_label = re.sub(r"<[^>]+>", "", label).strip()
        out.append({"label": clean_label, "disabled": "disabled" in attrs or str(attrs.get("aria-disabled", "")).lower() == "true", "attrs": attrs})
    return out


def _hidden_inputs(text: str) -> list[dict[str, str]]:
    out = []
    for raw_attrs in INPUT_RE.findall(text):
        attrs = _attrs(raw_attrs)
        if str(attrs.get("type", "")).lower() == "hidden":
            out.append({"name": str(attrs.get("name", "")), "value": str(attrs.get("value", ""))})
    return out


def _disabled_enabled(before: str, after: str) -> list[dict[str, Any]]:
    before_buttons = {b.get("label", ""): b for b in _buttons(before)}
    out = []
    for after_button in _buttons(after):
        label = str(after_button.get("label", ""))
        before_button = before_buttons.get(label)
        if before_button and before_button.get("disabled") != after_button.get("disabled"):
            out.append({"label": label, "before_disabled": before_button.get("disabled"), "after_disabled": after_button.get("disabled")})
    return out


def _capability_labels(text: str, buttons: list[dict[str, Any]], endpoints: list[str]) -> list[str]:
    blob = " ".join([text.lower(), " ".join(endpoints).lower(), " ".join(str(b.get("label", "")).lower() for b in buttons)])
    caps = []
    mapping = {
        "view_wallet": ("wallet", "balance"),
        "start_withdraw": ("withdraw", "payout", "transfer"),
        "approve_kyc": ("approve kyc", "kyc"),
        "export_users": ("export", "users.csv", "users"),
        "validate_session": ("session", "csrf", "refresh"),
        "access_admin_like_path": ("admin", "debug", "internal"),
        "view_affiliate": ("affiliate", "referral"),
    }
    for cap, tokens in mapping.items():
        if any(token in blob for token in tokens):
            caps.append(cap)
    return sorted(set(caps))
