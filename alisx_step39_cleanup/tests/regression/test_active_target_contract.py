from __future__ import annotations

import ast
from pathlib import Path

from alisx.core.active_request import ActiveRequest, host_for_url

ROOT = Path(__file__).resolve().parents[2]
ACTIVE_FILES = [
    ROOT / "alisx" / "nexus" / "active_verify.py",
    ROOT / "alisx" / "nexus" / "wide_hunter.py",
]


def test_active_request_derives_host_from_url() -> None:
    req = ActiveRequest(method="GET", url="http://127.0.0.1:8000/api/health", reason="test")
    req.assert_valid()
    assert req.host == "127.0.0.1:8000"
    assert host_for_url("https://example.com/a") == "example.com"


def test_active_modules_do_not_reference_free_target_in_rate_control() -> None:
    for path in ACTIVE_FILES:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func_name = getattr(node.func, "id", "") or getattr(node.func, "attr", "")
            if func_name not in {"wait_for_slot", "backoff_after_response"}:
                continue
            assert not (
                node.args
                and isinstance(node.args[0], ast.Name)
                and node.args[0].id == "target"
            ), f"{path}:{node.lineno} uses forbidden free variable target"


def test_active_modules_import_canonical_active_request() -> None:
    for path in ACTIVE_FILES:
        text = path.read_text(encoding="utf-8")
        assert "ActiveRequest" in text
        assert "wait_for_slot(target" not in text
        assert "backoff_after_response(target" not in text
