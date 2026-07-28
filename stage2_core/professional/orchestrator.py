from __future__ import annotations
import json, time
from dataclasses import asdict
from pathlib import Path
from stage2_core.config import Stage2Config
from stage2_core.models import Endpoint, RequestSpec, ResponseRecord
from stage2_core.request_builder import build_request
from stage2_core.replay import ReplayEngine
from stage2_core.safety import SafetyPolicy
from stage2_core.env import env_bool, env_int
from stage2_core.util import atomic_write_json, append_jsonl, redact, sha256_bytes
from .actors import load_professional_actors
from .corpus import extract_objects, values_by_actor
from .models import ProfessionalFinding, plain
from .target_intel import select_targets, score_endpoint
from .plugins import plugins
from .semantic import detect
from .verifier import verify
from .reporting import curl_line, write_report


def _make_actor_spec(base: RequestSpec, actor_headers: dict[str, str], suffix: str) -> RequestSpec:
    drops={"cookie","authorization"}
    h={k:v for k,v in base.headers.items() if k.lower() not in drops}
    h.update(actor_headers)
    return RequestSpec(base.endpoint_id+suffix, base.method, base.url, h, base.body, base.body_text, base.content_type, list(base.notes))

def _finding_id(check, ftype):
    return "v6find_" + sha256_bytes((check.id + check.url + ftype).encode())[:20]

def run_professional_v6(config: Stage2Config, ctx: dict, endpoints: list[Endpoint], edges: list) -> dict:
    out = config.output_dir / "professional_v6"
    out.mkdir(parents=True, exist_ok=True)
    actors = load_professional_actors(config)
    selected, scored = select_targets(endpoints, env_int("ALISX_V6_SELECTOR_MIN_SCORE", 45), env_int("ALISX_V6_MAX_TARGETS", config.max_endpoints))
    atomic_write_json(out / "target_scores.json", [asdict(x) for x in scored])
    atomic_write_json(out / "selected_targets.json", [score_endpoint(e).__dict__ for e in selected])
    replay = ReplayEngine(config)
    policy = SafetyPolicy(config)
    plug = plugins()
    checks_generated=checks_executed=baseline_executed=transport_errors=0
    findings=[]; verified_findings=[]; corpus=[]; family_counts={}; finding_counts={}; rejected=[]
    # Pre-seed object corpus from recorded workflow response bodies. This gives the
    # engine real object IDs/data before it starts live replay.
    for ep0 in selected:
        if isinstance(ep0.metadata, dict):
            rr = ep0.metadata.get("recorded_response") if isinstance(ep0.metadata.get("recorded_response"), dict) else None
            actor0 = (ep0.metadata.get("recorded_actor") or "A")
            if rr and rr.get("body_sample"):
                rec = ResponseRecord(int(rr.get("status") or 0), rr.get("headers") or {}, str(rr.get("body_sample") or ""), str(rr.get("body_sha256") or ""), 0, str(rr.get("content_type") or ""))
                corpus.extend(extract_objects(str(actor0), ep0.id, ep0.raw_url, rec, env_int("ALISX_V6_MAX_OBJECTS_PER_RESPONSE", 500)))
    for ep in selected:
        if checks_executed >= config.max_total_requests: break
        base_a = build_request(ep, ctx, next((a.headers for a in actors if a.name=="A"), {}), config=config)
        decision = policy.endpoint_allowed_for_baseline(ep, base_a.url)
        if not decision.allowed and not config.execute_unconfirmed:
            rejected.append({"endpoint_id": ep.id, "url": base_a.url, "reason": decision.reason}); continue
        baselines: dict[str, ResponseRecord] = {}
        base_specs: dict[str, RequestSpec] = {}
        for actor in actors:
            if actor.name == "NO_AUTH": continue
            spec = _make_actor_spec(base_a, actor.headers, ":"+actor.name)
            base_specs[actor.name] = spec
            res = ResponseRecord(0, {}, "", "", 0, error="plan_only") if config.mode == "plan_only" else replay.send(spec)
            baselines[actor.name] = res
            baseline_executed += 0 if config.mode == "plan_only" else 1
            if res.error: transport_errors += 1
            corpus.extend(extract_objects(actor.name, ep.id, spec.url, res, env_int("ALISX_V6_MAX_OBJECTS_PER_RESPONSE", 500)))
            append_jsonl(out / "baselines.jsonl", {"endpoint_id": ep.id, "actor": actor.name, "status": res.status, "error": res.error, "url": spec.url})
        baseline_a = baselines.get("A") or next(iter(baselines.values()), None)
        baseline_spec_a = base_specs.get("A") or base_a
        for p in plug:
            try:
                generated = p.generate(config, ep, baseline_spec_a, actors, corpus, baselines)
            except Exception as exc:
                append_jsonl(out / "plugin_errors.jsonl", {"plugin": getattr(p,"name",str(p)), "endpoint_id": ep.id, "error": type(exc).__name__+": "+str(exc)})
                continue
            for check in generated:
                checks_generated += 1
                family_counts[check.family] = family_counts.get(check.family,0)+1
                append_jsonl(out / "checks.jsonl", redact(plain(check)) if config.redact_secrets else plain(check))
                if checks_executed >= config.max_total_requests: break
                body = check.body_text.encode() if check.body_text is not None else None
                spec = RequestSpec(check.endpoint_id, check.method, check.url, check.headers, body, check.body_text, check.content_type, [])
                attack = ResponseRecord(0, {}, "", "", 0, error="plan_only") if config.mode == "plan_only" else replay.send(spec)
                checks_executed += 0 if config.mode == "plan_only" else 1
                if attack.error: transport_errors += 1
                # Foreign actor values used for BOLA / object swap detection.
                f_actor = str(check.evidence.get("foreign_actor") or ("B" if "B" in check.family or "B" in check.expected_rule else "A"))
                foreign_values = values_by_actor(corpus, f_actor)
                ok, ftype, sev, signal = detect(check, baseline_a, attack, foreign_values)
                verification=None; finding=None
                if ok:
                    verification = verify(replay, baseline_spec_a, check, lambda b,a: detect(check,b,a,foreign_values))
                    fid=_finding_id(check, ftype)
                    poc = curl_line(check.method, check.url, check.headers, check.body_text, config.redact_secrets)
                    finding={
                        "id": fid, "engine": "professional_v6", "family": check.family, "type": ftype,
                        "severity": sev, "confidence": "verified" if verification.get("verified") else "candidate",
                        "actor": check.actor, "endpoint_id": check.endpoint_id, "method": check.method, "url": check.url,
                        "expected_rule": check.expected_rule, "signal": signal,
                        "baseline_status": baseline_a.status if baseline_a else None, "attack_status": attack.status,
                        "verification": verification, "evidence": check.evidence, "poc": poc,
                        "created_at": int(time.time())
                    }
                    findings.append(finding)
                    if verification.get("verified"): verified_findings.append(finding)
                    finding_counts[ftype]=finding_counts.get(ftype,0)+1
                    append_jsonl(out / "findings.jsonl", redact(finding) if config.redact_secrets else finding)
                    append_jsonl(config.output_dir / "findings.jsonl", redact(finding) if config.redact_secrets else finding)
                    if verification.get("verified"):
                        append_jsonl(out / "verified_findings.jsonl", redact(finding) if config.redact_secrets else finding)
                append_jsonl(out / "results.jsonl", {"check": redact(plain(check)) if config.redact_secrets else plain(check), "attack_status": attack.status, "attack_error": attack.error, "finding_id": finding.get("id") if finding else None})
    summary={
        "engine": "ALISX Professional Bug Bounty Team Engine v8",
        "actors": [a.name for a in actors],
        "multi_actor_ready": any(a.name=="B" for a in actors),
        "low_role_ready": any(a.name=="LOW" for a in actors),
        "endpoints_input": len(endpoints),
        "selected_targets": len(selected),
        "baseline_executed": baseline_executed,
        "checks_generated": checks_generated,
        "checks_executed": checks_executed,
        "findings": len(findings),
        "verified_findings": len(verified_findings),
        "transport_errors": transport_errors,
        "requests_sent": replay.requests_sent,
        "rate_limit_events": len(replay.rate_limit_events),
        "object_refs": len(corpus),
        "object_refs_by_actor": {a.name: len([r for r in corpus if r.actor==a.name]) for a in actors},
        "family_counts": family_counts,
        "finding_counts": finding_counts,
        "rejected_targets": len(rejected),
        "crash_count": 0,
    }
    atomic_write_json(out / "object_corpus.json", [plain(x) for x in corpus])
    atomic_write_json(out / "summary.json", summary)
    atomic_write_json(out / "rejected_targets.json", rejected)
    write_report(out, summary, verified_findings, config.redact_secrets)
    return summary
