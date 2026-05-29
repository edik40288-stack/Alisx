from __future__ import annotations

from typing import Any

from .models import ResponseFingerprint


def header_delta(a: ResponseFingerprint, b: ResponseFingerprint) -> dict[str, Any]:
    ah = a.header_fingerprint
    bh = b.header_fingerprint
    keys = sorted(set(ah) | set(bh))
    changed = {k: {"baseline": ah.get(k), "mutated": bh.get(k)} for k in keys if ah.get(k) != bh.get(k)}
    return {
        "changed": changed,
        "added": {k: bh[k] for k in keys if k not in ah and k in bh},
        "removed": {k: ah[k] for k in keys if k in ah and k not in bh},
        "changed_count": len(changed),
    }


def cookie_delta(a: ResponseFingerprint, b: ResponseFingerprint) -> dict[str, Any]:
    ac = a.cookie_fingerprint
    bc = b.cookie_fingerprint
    keys = sorted(set(ac) | set(bc))
    changed = {k: {"baseline": ac.get(k), "mutated": bc.get(k)} for k in keys if ac.get(k) != bc.get(k)}
    return {"changed": changed, "changed_count": len(changed)}
