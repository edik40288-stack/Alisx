from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from alisx.legacy_redirect import DEPRECATED_MODULES, deprecated_module_map, redirect_legacy_command


def test_deprecated_modules_documented():
    names = {item.name for item in DEPRECATED_MODULES}
    assert "true_confirmed_verifier" in names
    assert "wide_hunter" in names
    assert "full_auto" in names
    doc = Path("docs/DEPRECATED_MODULES.md").read_text(encoding="utf-8")
    assert "Final status comes only" in doc
    assert "true_confirmed_verifier" in doc


def test_deprecated_map_is_machine_readable():
    data = deprecated_module_map()
    assert data
    assert all("replacement" in row and "note" in row for row in data)


def test_legacy_redirect_writes_unified_reports(tmp_path):
    seed = tmp_path / "seed"
    seed.mkdir()
    (seed / "requests.json").write_text(json.dumps([{
        "id": "r1",
        "method": "GET",
        "url": "https://example.com/api/wallet/123",
        "role": "victim",
        "status": 200,
        "response_body": "{\"wallet_id\":\"wallet_123\",\"owner_id\":\"victim\"}",
    }]), encoding="utf-8")

    class Args:
        input = str(tmp_path / "missing_input")
        reports = str(tmp_path / "reports")
        evidence = str(tmp_path / "evidence")
        seed_data = str(seed)
        target_url = "https://example.com/"
        decisions = None

    result = redirect_legacy_command(Args(), command_name="verify")
    assert result.reports_dir.endswith("reports")
    assert (tmp_path / "reports" / "FINAL_DECISIONS.json").exists()
    assert (tmp_path / "reports" / "UNIFIED_PIPELINE.json").exists()
    assert not (tmp_path / "reports" / "NEXUS_VERIFIED.json").exists()


def test_scripts_verify_command_redirects_to_unified(tmp_path):
    seed = tmp_path / "seed"
    seed.mkdir()
    (seed / "requests.json").write_text(json.dumps([{
        "id": "r1",
        "method": "GET",
        "url": "https://example.com/api/profile/1",
        "role": "victim",
        "status": 200,
        "response_body": "{\"profile_id\":\"profile_1\",\"owner_id\":\"victim\"}",
    }]), encoding="utf-8")
    cmd = [
        sys.executable,
        "scripts/alisx.py",
        "verify",
        "--input", str(tmp_path / "input"),
        "--reports", str(tmp_path / "reports"),
        "--seed-data", str(seed),
    ]
    completed = subprocess.run(cmd, cwd=Path.cwd(), text=True, capture_output=True, timeout=30)
    assert completed.returncode == 0, completed.stderr
    assert "DEPRECATED" in completed.stdout
    assert "ALISX unified pipeline finished" in completed.stdout
    assert (tmp_path / "reports" / "FINAL_DECISIONS.json").exists()
