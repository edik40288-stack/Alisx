from __future__ import annotations

from typing import Any


def compare_hashes(left: dict[str, Any], right: dict[str, Any]) -> dict[str, bool]:
    left_hashes = left.get("hashes", {}) if isinstance(left, dict) else {}
    right_hashes = right.get("hashes", {}) if isinstance(right, dict) else {}
    keys = sorted(set(left_hashes) | set(right_hashes))
    return {key: left_hashes.get(key) == right_hashes.get(key) for key in keys}
