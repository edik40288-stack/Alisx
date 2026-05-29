from __future__ import annotations

import json
import re
from typing import Any

from .response_fingerprint import _body

_KEY_RE = re.compile(r'"([A-Za-z_][A-Za-z0-9_\-]{1,80})"\s*:')
_VALUE_RE = re.compile(r'\b(admin|owner|member|guest|internal|private|public|denied|forbidden|unauthorized|allowed|permission|role|scope|tenant|workspace|billing|verified|unverified)\b', re.I)


def _load_jsonish(body: str) -> Any:
    try:
        return json.loads(body)
    except Exception:
        return None


def _flatten(value: Any, prefix: str = "") -> dict[str, str]:
    out: dict[str, str] = {}
    if isinstance(value, dict):
        for k, v in value.items():
            key = f"{prefix}.{k}" if prefix else str(k)
            out.update(_flatten(v, key))
    elif isinstance(value, list):
        out[prefix or "<list>"] = f"list[{len(value)}]"
        for i, item in enumerate(value[:20]):
            out.update(_flatten(item, f"{prefix}[{i}]" if prefix else f"[{i}]"))
    else:
        out[prefix or "<scalar>"] = str(value)[:240]
    return out


def semantic_body_delta(baseline_obj: Any, mutated_obj: Any) -> dict[str, Any]:
    """Semantic body comparison for weak signals hidden inside similar bodies."""
    bbody = _body(baseline_obj)
    mbody = _body(mutated_obj)
    bjson = _load_jsonish(bbody)
    mjson = _load_jsonish(mbody)

    if bjson is not None or mjson is not None:
        bflat = _flatten(bjson) if bjson is not None else {}
        mflat = _flatten(mjson) if mjson is not None else {}
        bkeys = set(bflat)
        mkeys = set(mflat)
        common = bkeys & mkeys
        value_changes = {
            k: {"baseline": bflat[k], "mutated": mflat[k]}
            for k in sorted(common)
            if bflat[k] != mflat[k]
        }
        return {
            "mode": "json",
            "added_keys": sorted(mkeys - bkeys)[:80],
            "removed_keys": sorted(bkeys - mkeys)[:80],
            "changed_values": dict(list(value_changes.items())[:80]),
            "changed_value_count": len(value_changes),
            "baseline_key_count": len(bkeys),
            "mutated_key_count": len(mkeys),
            "interesting_terms_added": sorted(set(_VALUE_RE.findall(mbody)) - set(_VALUE_RE.findall(bbody)))[:40],
        }

    bkeys = set(_KEY_RE.findall(bbody))
    mkeys = set(_KEY_RE.findall(mbody))
    bterms = set(x.lower() for x in _VALUE_RE.findall(bbody))
    mterms = set(x.lower() for x in _VALUE_RE.findall(mbody))
    return {
        "mode": "text",
        "added_keys": sorted(mkeys - bkeys)[:80],
        "removed_keys": sorted(bkeys - mkeys)[:80],
        "changed_values": {},
        "changed_value_count": 0,
        "baseline_key_count": len(bkeys),
        "mutated_key_count": len(mkeys),
        "interesting_terms_added": sorted(mterms - bterms)[:40],
    }
