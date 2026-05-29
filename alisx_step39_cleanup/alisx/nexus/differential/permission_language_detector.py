from __future__ import annotations

import re
from typing import Any

from .models import ResponseFingerprint
from .response_fingerprint import _body

_ROLE_WORDS = {
    "admin", "owner", "internal", "staff", "superuser", "root", "member", "guest",
    "role", "permission", "permissions", "scope", "scopes", "tenant", "workspace",
}
_ALLOW_WORDS = {"allowed", "granted", "enabled", "can", "authorized", "verified", "active"}
_DENY_WORDS = {"denied", "forbidden", "unauthorized", "disabled", "cannot", "unverified", "expired"}
_TOKEN_RE = re.compile(r"\b(" + "|".join(sorted(_ROLE_WORDS | _ALLOW_WORDS | _DENY_WORDS, key=len, reverse=True)) + r")\b", re.I)


def permission_language_delta(a: ResponseFingerprint, b: ResponseFingerprint, baseline_obj: Any | None = None, mutated_obj: Any | None = None) -> dict[str, Any]:
    btext = _body(baseline_obj) if baseline_obj is not None else " ".join(a.privilege_markers)
    mtext = _body(mutated_obj) if mutated_obj is not None else " ".join(b.privilege_markers)
    btokens = set(x.lower() for x in _TOKEN_RE.findall(btext)) | set(a.privilege_markers)
    mtokens = set(x.lower() for x in _TOKEN_RE.findall(mtext)) | set(b.privilege_markers)
    added = sorted(mtokens - btokens)
    removed = sorted(btokens - mtokens)
    return {
        "added_permission_terms": added[:60],
        "removed_permission_terms": removed[:60],
        "role_words_added": sorted(set(added) & _ROLE_WORDS),
        "allow_words_added": sorted(set(added) & _ALLOW_WORDS),
        "deny_words_removed": sorted(set(removed) & _DENY_WORDS),
        "privilege_escalation_language": bool((set(added) & {"admin", "owner", "internal", "staff", "superuser", "root"}) or (set(added) & _ALLOW_WORDS and set(removed) & _DENY_WORDS)),
    }
