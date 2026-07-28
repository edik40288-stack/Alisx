from __future__ import annotations
import json, os, sys, time, shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from realistic_bug_bounty_lab import start_server
from stage2_core.config import Stage2Config
from stage2_core.runner import run_stage2


def write_json(path: Path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2, sort_keys=True), encoding="utf-8")


def endpoint(node_id, method, url, kind="api_endpoint", body=None, params=None, content_type="application/json"):
    payload = {"params": params or []}
    if body is not None:
        payload["example_body"] = body
        payload["content_type"] = content_type
    return {
        "id": node_id,
        "method": method,
        "raw_url": url,
        "canonical_url": url,
        "path_template": url,
        "kind": kind,
        "node_role": "api_endpoint" if kind != "graphql" else "graphql_endpoint",
        "validation_status": "confirmed",
        "status_codes": [200],
        "payload_schema": payload,
        "metadata": {"canonical_url": url, "node_role": "api_endpoint"},
    }


def main():
    srv, base = start_server(0)
    out = ROOT / "out" / "acceptance_v7"
    if out.exists():
        shutil.rmtree(out)
    (out / "stage1").mkdir(parents=True)
    write_json(out / "stage1" / "session_A.secrets.json", {"cookies": [{"name": "sid", "value": "token-A"}], "authorization": "Bearer token-A"})
    write_json(out / "stage1" / "session_B.secrets.json", {"cookies": [{"name": "sid", "value": "token-B"}], "authorization": "Bearer token-B"})
    write_json(out / "stage1" / "session_LOW.secrets.json", {"cookies": [{"name": "sid", "value": "token-LOW"}], "authorization": "Bearer token-LOW"})
    nodes = [
        endpoint("me", "GET", base + "/api/me"),
        endpoint("userA", "GET", base + "/api/users/100", params=[{"name":"id","location":"path","example":"100","type":"String"}]),
        endpoint("userB", "GET", base + "/api/users/200", params=[{"name":"id","location":"path","example":"200","type":"String"}]),
        endpoint("patchUserA", "PATCH", base + "/api/users/100", body={"nickname":"a-test"}, params=[{"name":"id","location":"path","example":"100","type":"String"},{"name":"nickname","location":"body","example":"a-test","type":"String"},{"name":"isAdmin","location":"body","example":False,"type":"Boolean"}]),
        endpoint("secureUserA", "GET", base + "/api/secure/users/100", params=[{"name":"id","location":"path","example":"100","type":"String"}]),
        endpoint("securePatchUserA", "PATCH", base + "/api/secure/users/100", body={"nickname":"safe"}, params=[{"name":"id","location":"path","example":"100","type":"String"},{"name":"nickname","location":"body","example":"safe","type":"String"}]),
        endpoint("docA", "GET", base + "/api/documents/doc-A-001", params=[{"name":"document_id","location":"path","example":"doc-A-001","type":"String"}]),
        endpoint("patchDocA", "PATCH", base + "/api/documents/doc-A-001", body={"title":"changed"}, params=[{"name":"document_id","location":"path","example":"doc-A-001","type":"String"},{"name":"title","location":"body","example":"changed","type":"String"}]),
        endpoint("fileA", "GET", base + "/api/files/file-A-001/download", params=[{"name":"file_id","location":"path","example":"file-A-001","type":"String"}]),
        endpoint("admin", "GET", base + "/api/admin/stats"),
        endpoint("payOrder", "POST", base + "/api/orders/ord-A-001/pay", body={"amount":19900}, params=[{"name":"order_id","location":"path","example":"ord-A-001","type":"String"},{"name":"amount","location":"body","example":19900,"type":"Integer"}]),
        endpoint("stateOrder", "POST", base + "/api/orders/ord-A-001/state", body={"state":"paid"}, params=[{"name":"order_id","location":"path","example":"ord-A-001","type":"String"},{"name":"state","location":"body","example":"paid","type":"String"}]),
        endpoint("securePay", "POST", base + "/api/secure/orders/ord-A-001/pay", body={"amount":19900}, params=[{"name":"order_id","location":"path","example":"ord-A-001","type":"String"},{"name":"amount","location":"body","example":19900,"type":"Integer"}]),
        endpoint("graphql", "POST", base + "/graphql", kind="graphql", body={"query":"query User($userId: ID!){ user(id:$userId){ id email tenant_id secret } }", "variables":{"userId":"100"}}, params=[{"name":"userId","location":"body","example":"100","type":"String"}]),
        endpoint("cors", "GET", base + "/api/cors/private"),
        endpoint("public", "GET", base + "/api/public/info"),
    ]
    write_json(out / "stage1" / "target_context_schema.json", {"target": base, "nodes": nodes, "edges": []})

    env = {
        "ALISX_ALLOWED_HOSTS": "127.0.0.1,localhost",
        "ALISX_STAGE2_CONFIRM_AUTHORIZED_TARGET": "true",
        "ALISX_STAGE2_CONTEXT_PATH": str(out / "stage1" / "target_context_schema.json"),
        "ALISX_STAGE2_OUTPUT_DIR": str(out / "stage2"),
        "ALISX_STAGE2_SESSION_STATE_PATH": str(out / "stage1" / "session_A.secrets.json"),
        "ALISX_PRO_SESSION_A_PATH": str(out / "stage1" / "session_A.secrets.json"),
        "ALISX_PRO_SESSION_B_PATH": str(out / "stage1" / "session_B.secrets.json"),
        "ALISX_PRO_SESSION_LOW_PATH": str(out / "stage1" / "session_LOW.secrets.json"),
        "ALISX_STAGE2_ALLOWED_METHODS": "GET,POST,PUT,PATCH,DELETE,OPTIONS",
        "ALISX_STAGE2_EXECUTION_PROFILE": "aggressive",
        "ALISX_STAGE2_ENABLE_EXECUTION_PROFILE_GATES": "false",
        "ALISX_STAGE2_ENABLE_STATE_CHANGING_BASELINE": "true",
        "ALISX_STAGE2_ENABLE_DESTRUCTIVE_BASELINE": "true",
        "ALISX_STAGE2_ENABLE_STATE_CHANGING_MUTATIONS": "true",
        "ALISX_STAGE2_ENABLE_DESTRUCTIVE_MUTATIONS": "true",
        "ALISX_STAGE2_ALLOW_DESTRUCTIVE": "true",
        "ALISX_STAGE2_DESTRUCTIVE_CONFIRMATION": "I_UNDERSTAND_THIS_IS_AUTHORIZED",
        "ALISX_STAGE2_REQUIRE_DESTRUCTIVE_CONFIRMATION": "false",
        "ALISX_STAGE2_EXECUTE_UNCONFIRMED": "true",
        "ALISX_STAGE2_SEND_BODY_WITH_METHODS": "GET,POST,PUT,PATCH,DELETE,OPTIONS",
        "ALISX_STAGE2_MODE": "run",
        "ALISX_STAGE2_ENABLE_NETWORK": "true",
        "ALISX_STAGE2_MAX_TOTAL_REQUESTS": "2500",
        "ALISX_STAGE2_RATE_LIMIT_RPS": "100",
        "ALISX_STAGE2_TIMEOUT_SECONDS": "5",
        "ALISX_STAGE2_STORE_RESPONSE_BODIES": "true",
        "ALISX_PROFESSIONAL_V6_ENABLED": "true",
        "ALISX_PROFESSIONAL_V6_REPLACE_LEGACY_STAGE2": "true",
        "ALISX_V6_SELECTOR_MIN_SCORE": "0",
        "ALISX_V6_MAX_TARGETS": "100",
        "ALISX_V6_VERIFY_FINDINGS": "true",
        "ALISX_V6_VERIFY_REPLAY_COUNT": "2",
        "ALISX_STAGE2_MASS_ASSIGNMENT_FIELDS_JSON": json.dumps({"isAdmin": True, "role": "admin", "tenant_id": "tenant-B", "owner_id": "200", "amount": 1, "state": "paid"}),
    }
    old = {k: os.environ.get(k) for k in env}
    os.environ.update(env)
    try:
        # load config only from the env block generated by this benchmark
        cfg = Stage2Config.from_env("/tmp/alisx-v7-no-dotenv-file")
        summary = run_stage2(cfg)
    finally:
        for k, v in old.items():
            if v is None: os.environ.pop(k, None)
            else: os.environ[k] = v
        srv.shutdown()

    findings_path = out / "stage2" / "professional_v6" / "findings.jsonl"
    findings = []
    if findings_path.exists():
        for line in findings_path.read_text(encoding="utf-8").splitlines():
            if line.strip(): findings.append(json.loads(line))
    types = sorted({f.get("type") for f in findings})
    required = {
        "no_auth_private_access",
        "cross_actor_private_resource_access",
        "low_role_private_resource_access",
        "broken_object_level_authorization",
        "mass_assignment_trusted_field",
        "business_logic_price_amount_tamper",
        "business_logic_state_jump",
        "graphql_schema_exposure",
        "credentialed_cors_origin",
    }
    found = set(types)
    acceptance = {
        "summary": summary,
        "finding_types": types,
        "finding_count": len(findings),
        "required_types": sorted(required),
        "missing_required_types": sorted(required - found),
        "passed": not (required - found) and summary.get("professional_v6", {}).get("transport_errors", 0) == 0,
        "output_dir": str(out),
    }
    write_json(out / "ACCEPTANCE_V7_RESULT.json", acceptance)
    print(json.dumps(acceptance, indent=2, sort_keys=True))
    if not acceptance["passed"]:
        raise SystemExit(2)

if __name__ == "__main__":
    main()
