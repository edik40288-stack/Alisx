from __future__ import annotations

import json
from pathlib import Path

from alisx.nexus.mutation import run_mutation_engine


def _capture(path: Path, *, method: str, url: str, body=None, status=200, cookie="lab_session=attacker") -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({
        "capture_role": "attacker",
        "request": {
            "method": method,
            "url": url,
            "headers": {"cookie": cookie, "content-type": "application/json"},
            "body": body,
        },
        "response": {"status": status, "body": {"ok": True}},
    }), encoding="utf-8")


def test_mutation_engine_keeps_all_useful_requests_not_top_window(tmp_path):
    input_dir = tmp_path / "input"
    reports = tmp_path / "reports"
    # 20 useful API/action requests. top=5 must not drop coverage.
    useful_urls = []
    for i in range(20):
        url = f"http://127.0.0.1:8000/api/useful/{i}"
        useful_urls.append(url)
        _capture(input_dir / f"attacker_useful_{i}.json", method="POST", url=url, body={"id": i, "value": "x"})
    # Static/noise requests should not receive mutation targets.
    _capture(input_dir / "attacker_static_css.json", method="GET", url="http://127.0.0.1:8000/static/style.css")
    _capture(input_dir / "attacker_favicon.json", method="GET", url="http://127.0.0.1:8000/favicon.ico")

    result = run_mutation_engine(input_dir=input_dir, reports_dir=reports, top=5).to_dict()

    target_urls = {t["endpoint"] for t in result["targets"]}
    candidate_urls = {c["target"]["endpoint"] for c in result["candidates"]}
    assert set(useful_urls).issubset(target_urls)
    assert set(useful_urls).issubset(candidate_urls)
    assert "http://127.0.0.1:8000/static/style.css" not in target_urls
    assert "http://127.0.0.1:8000/favicon.ico" not in target_urls
    assert result["request_count"] == 22
    assert len(result["targets"]) == 20
    assert len(candidate_urls) >= 20
