from __future__ import annotations

from pathlib import Path

from alisx.core.evidence_store import EvidenceStore, redact_text
from alisx.evidence.store import EvidenceStore as TargetEvidenceStore


def test_redaction_removes_tokens_and_cookies_from_public_text():
    text = 'Authorization: Bearer abc.def.ghi\nCookie: session=secret; csrftoken=secret\nemail=a@example.com'
    redacted = redact_text(text)
    assert "abc.def.ghi" not in redacted
    assert "session=secret" not in redacted
    assert "a@example.com" not in redacted
    assert "<REDACTED_TOKEN>" in redacted
    assert "<REDACTED_COOKIE>" in redacted


def test_evidence_store_writes_canonical_redacted_public_record(tmp_path: Path):
    store = EvidenceStore(tmp_path / "evidence", full_authorized_mode=False)
    record = store.add_record(
        request_metadata={"method": "GET", "headers": {"Authorization": "Bearer topsecret", "Cookie": "sid=secret"}},
        response_metadata={"status": 200, "Set-Cookie": "sid=other"},
        request_body='{"token":"secret", "email":"owner@example.com"}',
        response_body='{"private":"value"}',
        replay_attempt_ids=["replay-1", "replay-2"],
        role_information={"actor": "attacker", "victim": "victim"},
        owner_markers=["owner_id:123"],
        private_markers=["email"],
        capability_markers=["workspace.read"],
        source="test",
    )
    public = store.public_report_view(record.evidence_id)
    assert public["hashes"]["request_body_sha256"]
    assert public["full_local_body_path"] is None if "full_local_body_path" in public else True
    assert "topsecret" not in str(public)
    assert "sid=secret" not in str(public)
    assert "owner@example.com" not in public["redacted_body_sample"]
    assert public["replay_attempt_ids"] == ["replay-1", "replay-2"]
    assert public["owner_markers"] == ["owner_id:123"]


def test_full_body_is_local_only_when_authorized(tmp_path: Path):
    store = EvidenceStore(tmp_path / "evidence", full_authorized_mode=True)
    record = store.add_record(request_body="raw secret body", response_body="raw response")
    assert record.full_local_body_path is not None
    assert Path(record.full_local_body_path).exists()
    public = store.public_report_view(record.evidence_id)
    assert "full_local_body_path" not in public


def test_target_architecture_import_path_exists(tmp_path: Path):
    store = TargetEvidenceStore(tmp_path / "evidence")
    record = store.write_legacy_artifact("old_writer", {"request": {"url": "/x"}, "body": "token=secret"})
    assert record.source == "legacy:old_writer"


def test_full_local_body_path_is_private_index_only_not_public_json(tmp_path: Path):
    store = EvidenceStore(tmp_path / "evidence", full_authorized_mode=True)
    record = store.add_record(
        request_metadata={"url": "https://target.test/api/private"},
        request_body="raw request secret",
        response_body="raw response secret",
        private=True,
        source="privacy-regression",
    )

    public_path = store.public_dir / f"{record.evidence_id}.json"
    public_text = public_path.read_text(encoding="utf-8")
    assert "full_local_body_path" not in public_text
    assert str(record.full_local_body_path) not in public_text

    private_index = store.private_index_view()
    entry = private_index["entries"][record.evidence_id]
    assert entry["full_local_body_path"] == record.full_local_body_path
    assert Path(entry["full_local_body_path"]).exists()
