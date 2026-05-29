from __future__ import annotations

import hashlib
import json
import re
from typing import Any

IDENTITY_KEYS = {
    "account_marker", "actor_account_id", "account_id", "user_id", "owner_id", "object_owner",
    "wallet_owner", "profile_id", "subject", "sub", "tenant_id", "org_id", "customer_id",
    "identity", "victim_identity", "attacker_identity",
}

OPAQUE_RE = re.compile(r"\b[A-Za-z0-9][A-Za-z0-9_.:-]{5,80}\b")
PAIR_RE = re.compile(r'"?(account_id|user_id|owner_id|object_owner|wallet_owner|actor_account_id|sub|subject|tenant_id|customer_id)"?\s*[:=]\s*"?([A-Za-z0-9_.:-]{2,120})"?', re.I)


def stable_identity_id(seed: Any) -> str:
    return "idn_" + hashlib.sha256(json.dumps(seed, sort_keys=True, default=str).encode()).hexdigest()[:20]


def normalize_identity(value: Any) -> str:
    """Return a comparable, low-noise identity token.

    This does not try to crack hashes.  It removes wrappers/noise so raw IDs,
    owner markers and auth markers can be compared consistently when an alias
    bridge exists in the capture/execution evidence.
    """
    if value is None:
        return ""
    if isinstance(value, (dict, list, tuple, set)):
        value = json.dumps(value, sort_keys=True, default=str)
    s = str(value).strip().strip('"\'')
    if not s or s.lower() in {"unknown", "none", "null", "anonymous", "<redacted_token>", "<redacted>"}:
        return ""
    low = s.lower()
    for prefix in ("owner:", "account:", "user:", "acct:", "sub:", "auth:", "actor:"):
        if low.startswith(prefix):
            s = s[len(prefix):]
            low = s.lower()
            break
    return re.sub(r"\s+", "", s)


def add_alias(aliases: set[str], value: Any) -> None:
    norm = normalize_identity(value)
    if norm:
        aliases.add(norm)


def collect_aliases(*sources: Any, role_hint: str | None = None) -> set[str]:
    aliases: set[str] = set()
    for source in sources:
        _collect_from_source(source, aliases, role_hint=role_hint)
    return aliases


def _collect_from_source(source: Any, aliases: set[str], role_hint: str | None = None) -> None:
    if source is None:
        return
    if isinstance(source, (str, int, float)):
        add_alias(aliases, source)
        _collect_from_text(str(source), aliases, role_hint=role_hint)
        return
    if isinstance(source, dict):
        for key, value in source.items():
            key_l = str(key).lower()
            if key_l in IDENTITY_KEYS or key_l.endswith("_owner") or key_l.endswith("_account_id") or key_l.endswith("_user_id"):
                add_alias(aliases, value)
            if key_l in {"metadata", "identity_aliases", "aliases", "owner_aliases", "auth_context", "profile"}:
                _collect_from_source(value, aliases, role_hint=role_hint)
            if key_l in {"response_sample", "body", "raw", "text"}:
                _collect_from_text(str(value), aliases, role_hint=role_hint)
        return
    if isinstance(source, (list, tuple, set)):
        for item in source:
            _collect_from_source(item, aliases, role_hint=role_hint)
        return
    _collect_from_text(str(source), aliases, role_hint=role_hint)


def _collect_from_text(text: str, aliases: set[str], role_hint: str | None = None) -> None:
    if not text:
        return
    for _, value in PAIR_RE.findall(text):
        add_alias(aliases, value)
    if role_hint and role_hint.lower() in text.lower():
        # Keep semantic role markers as aliases only when the text explicitly
        # contains that role.  This helps synthetic/minimal labs without letting
        # generic words become owners.
        add_alias(aliases, role_hint.lower())


def resolve_relationship(*, attacker_identity: Any, victim_identity: Any, object_owner: Any, response: Any = "", object_id: Any = "", metadata: dict[str, Any] | None = None) -> dict[str, Any]:
    metadata = metadata or {}
    attacker_aliases = collect_aliases(attacker_identity, metadata.get("attacker_aliases"), metadata.get("attacker_identity_aliases"), role_hint="attacker")
    victim_aliases = collect_aliases(victim_identity, metadata.get("victim_aliases"), metadata.get("victim_identity_aliases"), role_hint="victim")
    owner_aliases = collect_aliases(object_owner, metadata.get("owner_aliases"), metadata.get("object_owner_aliases"), role_hint="victim")

    # If the bridge observed owner from victim-original evidence, it is a valid
    # victim alias. This is the important link for hashed auth marker -> raw
    # owner marker on ultra-empty accounts.
    if metadata.get("owner_source") in {"victim_env", "victim_exec", "victim_original", "victim_response"}:
        victim_aliases.update(owner_aliases)

    attacker_aliases = {x for x in attacker_aliases if x}
    victim_aliases = {x for x in victim_aliases if x}
    owner_aliases = {x for x in owner_aliases if x}

    owner_victim_overlap = bool(owner_aliases & victim_aliases)
    owner_attacker_overlap = bool(owner_aliases & attacker_aliases)
    attacker_victim_overlap = bool(attacker_aliases & victim_aliases)
    attacker_ne_owner = bool(owner_aliases and attacker_aliases and not owner_attacker_overlap)
    belongs_to_victim = bool(owner_victim_overlap)

    response_text = str(response or "")
    marker_aliases = victim_aliases | owner_aliases | {normalize_identity(object_id)}
    victim_private_marker = any(alias and alias in response_text for alias in marker_aliases) or any(t in response_text.lower() for t in ("victim", "private", "owner", "balance", "kyc", "secret"))

    signals = [attacker_ne_owner, belongs_to_victim, victim_private_marker]
    confidence = round(sum(int(x) for x in signals) / len(signals), 4)
    reason = "ownership_proven" if confidence >= 0.9 else "ownership_incomplete"
    if attacker_victim_overlap and not owner_victim_overlap:
        reason = "identity_alias_collision"
        confidence = min(confidence, 0.6667)

    return {
        "attacker_aliases": sorted(attacker_aliases),
        "victim_aliases": sorted(victim_aliases),
        "owner_aliases": sorted(owner_aliases),
        "attacker_ne_owner": attacker_ne_owner,
        "object_belongs_to_victim": belongs_to_victim,
        "victim_private_marker": victim_private_marker,
        "ownership_confidence": confidence,
        "reason": reason,
        "identity_resolution_id": stable_identity_id({"a": sorted(attacker_aliases), "v": sorted(victim_aliases), "o": sorted(owner_aliases)}),
    }
