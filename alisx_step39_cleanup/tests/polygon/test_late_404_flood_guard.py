import json
from pathlib import Path

from alisx.capture import target_bootstrap


def test_target_bootstrap_does_not_materialize_404_pages_or_expand_links(tmp_path, monkeypatch):
    input_dir = tmp_path / "input"
    reports_dir = tmp_path / "reports"
    calls = []

    def fake_fetch(url, timeout, *, method="GET", follow_redirects=None):
        calls.append(url)
        if url.endswith("/ok") or url.rstrip("/").endswith("127.0.0.1:8000"):
            return 200, {"Content-Type": "text/html"}, url, b'<html><a href="/missing">missing</a><a href="/ok">ok</a></html>', "OK"
        if url.endswith("/missing"):
            return 404, {"Content-Type": "text/html"}, url, b'<html><a href="/admin">admin</a><a href="/ghost">ghost</a></html>', "OK"
        return 404, {"Content-Type": "text/html"}, url, b'<html><a href="/ghost2">ghost2</a></html>', "OK"

    monkeypatch.setattr(target_bootstrap, "COMMON_START_PATHS", ("/", "/missing"))
    monkeypatch.setattr(target_bootstrap, "_fetch", fake_fetch)
    monkeypatch.setenv("ALISX_BOOTSTRAP_MIN_DELAY_SEC", "0")
    monkeypatch.setenv("ALISX_BOOTSTRAP_MAX_DELAY_SEC", "0")
    monkeypatch.setenv("ALISX_BOOTSTRAP_MAX_PAGES", "6")

    visits = target_bootstrap.run_target_bootstrap_capture(
        input_dir=input_dir,
        reports_dir=reports_dir,
        target_url="http://127.0.0.1:8000",
    )

    assert visits
    stored_records = [json.loads(p.read_text()) for p in sorted(input_dir.glob("bootstrap_*.json"))]
    assert stored_records
    assert all(200 <= int(item["status"]) < 400 for item in stored_records)
    assert all(item["executable_capture"] is True for item in stored_records)
    assert not any("ghost" in url for url in calls), calls
    report = json.loads((reports_dir / "TARGET_BOOTSTRAP_CAPTURE.json").read_text())
    missing = [row for row in report if row["status"] == 404]
    assert missing
    assert all(not row.get("source_file") for row in missing)


def test_max_power_bootstrap_default_is_not_unbounded(monkeypatch):
    monkeypatch.setenv("ALISX_LAB_MAX_POWER", "true")
    monkeypatch.delenv("ALISX_BOOTSTRAP_MAX_PAGES", raising=False)
    captured = []

    def fake_fetch(url, timeout, *, method="GET", follow_redirects=None):
        captured.append(url)
        return 404, {"Content-Type": "text/html"}, url, b"not found", "OK"

    monkeypatch.setattr(target_bootstrap, "COMMON_START_PATHS", tuple(f"/p{i}" for i in range(200)))
    monkeypatch.setattr(target_bootstrap, "_fetch", fake_fetch)
    monkeypatch.setenv("ALISX_BOOTSTRAP_MIN_DELAY_SEC", "0")
    monkeypatch.setenv("ALISX_BOOTSTRAP_MAX_DELAY_SEC", "0")
    target_bootstrap.run_target_bootstrap_capture(
        input_dir=Path("/tmp") / "alisx_bootstrap_guard_input",
        reports_dir=Path("/tmp") / "alisx_bootstrap_guard_report",
        target_url="http://127.0.0.1:8000",
    )
    assert len(captured) <= 90
