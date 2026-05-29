from __future__ import annotations

"""Runtime auth/mutation invariant audit for ALIS X.

This tool is intentionally external to the execution pipeline: it does not fix,
heal, suppress, or mutate requests. It reads produced runtime artifacts and fails
when a 401/403 or wrong actor/session envelope can pass from one stage into the
next one as a usable mutation/replay/proof baseline.
"""

import argparse
import json
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Iterable

BAD_AUTH = {401, 403}
GOOD_AUTH_MIN = 200
GOOD_AUTH_MAX = 399
AUTH_HEADER_KEYS = {"authorization", "cookie", "x-csrf-token", "x-xsrf-token", "x-requested-with"}
SESSION_MARKERS = {"session", "sid", "csrf", "xsrf", "remember", "tenant", "workspace", "jwt", "bearer", "cookie"}


@dataclass
class Finding:
    severity: str
    stage: str
    code: str
    message: str
    path: str | None = None
    hint: str | None = None


def _read_json(path: Path) -> Any | None:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


def _walk_json_files(root: Path) -> Iterable[Path]:
    if not root.exists():
        return []
    return (p for p in root.rglob("*.json") if p.is_file() and "__pycache__" not in p.parts)


def _iter_dicts(obj: Any) -> Iterable[dict[str, Any]]:
    if isinstance(obj, dict):
        yield obj
        for v in obj.values():
            yield from _iter_dicts(v)
    elif isinstance(obj, list):
        for x in obj:
            yield from _iter_dicts(x)


def _status(d: dict[str, Any]) -> int | None:
    for k in ("status", "status_code", "http_status", "response_status", "baseline_status"):
        v = d.get(k)
        if isinstance(v, int):
            return v
        if isinstance(v, str) and v.isdigit():
            return int(v)
    resp = d.get("response")
    if isinstance(resp, dict):
        return _status(resp)
    return None


def _role(d: dict[str, Any]) -> str | None:
    for k in ("role", "actor", "account_role", "identity_role", "source_role"):
        v = d.get(k)
        if isinstance(v, str) and v.strip():
            return v.lower().strip()
    return None


def _headers(d: dict[str, Any]) -> dict[str, Any]:
    h = d.get("headers") or d.get("request_headers")
    if isinstance(h, dict):
        return {str(k).lower(): v for k, v in h.items()}
    req = d.get("request")
    if isinstance(req, dict):
        return _headers(req)
    return {}


def _body(d: dict[str, Any]) -> Any:
    for k in ("body", "json", "request_body", "payload"):
        if k in d:
            return d.get(k)
    req = d.get("request")
    if isinstance(req, dict):
        return _body(req)
    return None


def _url(d: dict[str, Any]) -> str:
    for k in ("url", "endpoint", "path"):
        v = d.get(k)
        if isinstance(v, str):
            return v
    req = d.get("request")
    if isinstance(req, dict):
        return _url(req)
    return ""


def _has_auth_material(d: dict[str, Any]) -> bool:
    headers = _headers(d)
    if any(k in headers and str(headers.get(k) or "").strip() for k in AUTH_HEADER_KEYS):
        return True
    text = json.dumps(d, ensure_ascii=False).lower()
    return any(m in text for m in SESSION_MARKERS)


def _looks_mutation_or_replay_file(path: Path) -> bool:
    name = path.name.lower()
    parts = "/".join(path.parts).lower()
    return any(x in name or x in parts for x in ("mutation", "replay", "executor", "proof", "decision", "baseline", "harness"))


def audit(data_dir: Path) -> tuple[list[Finding], dict[str, Any]]:
    findings: list[Finding] = []
    stats: dict[str, Any] = {
        "json_files": 0,
        "records": 0,
        "bad_auth_records": 0,
        "bad_auth_inside_mutation_replay": 0,
        "missing_auth_material_on_executable": 0,
        "actor_mixing_suspicions": 0,
    }

    reports = data_dir / "reports"
    proofs = data_dir / "proofs"
    runtime = data_dir / "runtime"
    input_dir = data_dir / "input"

    for required in (reports, input_dir):
        if not required.exists():
            findings.append(Finding("BLOCKER", "startup", "MISSING_STAGE_DIR", f"missing {required}", str(required), "run platform first or check cleanup/startup paths"))

    role_cookie_fingerprint: dict[str, set[str]] = {}

    for root in (input_dir, runtime, reports, proofs):
        for path in _walk_json_files(root):
            stats["json_files"] += 1
            obj = _read_json(path)
            if obj is None:
                continue
            for d in _iter_dicts(obj):
                stats["records"] += 1
                st = _status(d)
                role = _role(d)
                headers = _headers(d)
                cookie = str(headers.get("cookie") or "")[:120]
                if role and cookie:
                    role_cookie_fingerprint.setdefault(role, set()).add(cookie)

                if st in BAD_AUTH:
                    stats["bad_auth_records"] += 1
                    if _looks_mutation_or_replay_file(path):
                        stats["bad_auth_inside_mutation_replay"] += 1
                        findings.append(Finding(
                            "BLOCKER",
                            "mutation/replay/proof",
                            "BAD_AUTH_USED_AFTER_CAPTURE",
                            f"{st} record appears inside executable/replay/proof stage: role={role} url={_url(d)[:180]}",
                            str(path),
                            "401/403 may be diagnostic evidence, but must not become mutation/replay/proof baseline",
                        ))

                executable = any(str(d.get(k, "")).lower() in {"execute", "executed", "replay", "mutate", "proof", "baseline"} for k in ("mode", "kind", "stage", "type", "action"))
                if executable and st is not None and GOOD_AUTH_MIN <= st <= GOOD_AUTH_MAX and not _has_auth_material(d):
                    stats["missing_auth_material_on_executable"] += 1
                    findings.append(Finding(
                        "WARN",
                        "executor/replay",
                        "EXECUTABLE_WITHOUT_AUTH_MATERIAL",
                        f"successful executable-like record has no visible auth/session material: status={st} role={role} url={_url(d)[:180]}",
                        str(path),
                        "verify auth_context/session_capture/private_material bridge for this stage",
                    ))

                body = _body(d)
                if body is None and _looks_mutation_or_replay_file(path) and ("post" in json.dumps(d).lower() or "graphql" in _url(d).lower()):
                    findings.append(Finding(
                        "WARN",
                        "mutation/replay",
                        "BODY_LOST_IN_EXECUTABLE_STAGE",
                        f"possible POST/GraphQL executable record with body=null: role={role} url={_url(d)[:180]}",
                        str(path),
                        "body loss creates false 401/400 and weak mutations",
                    ))

    roles = sorted(role_cookie_fingerprint)
    for i, r1 in enumerate(roles):
        for r2 in roles[i + 1:]:
            overlap = role_cookie_fingerprint[r1] & role_cookie_fingerprint[r2]
            if overlap and {r1, r2} & {"attacker", "victim"}:
                stats["actor_mixing_suspicions"] += len(overlap)
                findings.append(Finding(
                    "BLOCKER",
                    "identity/session",
                    "ACTOR_COOKIE_MIXING",
                    f"same cookie fingerprint seen for roles {r1} and {r2}",
                    None,
                    "actor envelope isolation is broken or role attribution is wrong",
                ))

    # Stage-level artifact checks: these catch missing transitions even when no obvious 401 is present.
    expected_artifacts = [
        ("capture/filter", reports / "ADAPTIVE_NOISE_SUPPRESSION.json"),
        ("pairing", reports / "PAIRED_CAPTURE_GUARD.json"),
        ("mutation", reports / "MUTATION_ENGINE.json"),
        ("guarded_executor", reports / "GUARDED_EXECUTOR.json"),
        ("replay", reports / "REPLAY_HARNESS.json"),
        ("proof", reports / "PROOF_CORE_V3.json"),
        ("decision", reports / "FINAL_DECISIONS.json"),
        ("quality", reports / "POST_CAPTURE_QUALITY_GATE.json"),
    ]
    for stage, path in expected_artifacts:
        if not path.exists():
            findings.append(Finding("WARN", stage, "MISSING_EXPECTED_ARTIFACT", f"expected runtime artifact not found: {path.name}", str(path), "stage may not have run or report name changed"))

    blockers = sum(1 for f in findings if f.severity == "BLOCKER")
    warnings = sum(1 for f in findings if f.severity == "WARN")
    stats["blockers"] = blockers
    stats["warnings"] = warnings
    stats["verdict"] = "FAIL" if blockers else ("WARN" if warnings else "PASS")
    return findings, stats


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data-dir", default="data", help="ALIS X data directory")
    ap.add_argument("--out", default="data/reports/RUNTIME_AUTH_MUTATION_INVARIANTS.json")
    args = ap.parse_args(argv)

    findings, stats = audit(Path(args.data_dir))
    out = {"stats": stats, "findings": [asdict(f) for f in findings]}
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")

    print(f"ALIS runtime auth/mutation invariant audit: {stats['verdict']} blockers={stats['blockers']} warnings={stats['warnings']} records={stats['records']}")
    for f in findings[:30]:
        print(f"[{f.severity}] {f.stage}/{f.code}: {f.message} :: {f.path or '-'}")
    return 2 if stats["blockers"] else (1 if stats["warnings"] else 0)


if __name__ == "__main__":
    raise SystemExit(main())
