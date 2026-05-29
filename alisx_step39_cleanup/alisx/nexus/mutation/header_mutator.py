from __future__ import annotations

from .mutation_plan import MutationCandidate, MutationTarget, stable_mutation_id


def generate_header_mutations(target: MutationTarget, headers: dict[str, str] | None = None) -> list[MutationCandidate]:
    headers = dict(headers or {})
    out: list[MutationCandidate] = []
    plans = [
        ("forwarded_host_boundary", {"X-Forwarded-Host": "alisx-boundary.invalid"}, "test host trust boundary", 70),
        ("original_url_boundary", {"X-Original-URL": "/alisx-boundary-probe"}, "test routing trust boundary", 68),
        ("method_override_boundary", {"X-HTTP-Method-Override": "GET"}, "test method override boundary", 66),
    ]
    # Multipart Content-Type contains a boundary that must match the raw body.
    # Do not mutate it as a plain header; the mutation stage gate will reject
    # malformed multipart pairs too, but avoiding these candidates reduces 400/422 noise.
    if "multipart/form-data" not in _header_lookup(headers, "content-type").lower():
        plans.extend([
            ("content_type_json_text", {"Content-Type": "text/plain"}, "test parser confusion", 60),
            ("content_type_form_json", {"Content-Type": "application/x-www-form-urlencoded"}, "test parser confusion", 60),
        ])
    for operator, add_headers, reason, priority in plans:
        mutated_headers = {**headers, **add_headers}
        out.append(MutationCandidate(
            mutation_id=stable_mutation_id(target, "header", operator, ",".join(add_headers), reason),
            family="header",
            operator=operator,
            mutation_reason=reason,
            target=target,
            field_path=",".join(add_headers),
            original_preview="<headers>",
            mutated_preview=str(add_headers),
            mutated_request={"method": target.method, "url": target.endpoint, "headers": mutated_headers, "body": None},
            expected_signal="routing/cache/auth/parser differential",
            priority=priority,
            evidence={"source": "header_mutator", "added_headers": add_headers},
        ))
    return out


def _header_lookup(headers: dict[str, str], name: str) -> str:
    wanted = str(name or "").lower().replace("_", "-")
    for key, value in (headers or {}).items():
        if str(key).lower().replace("_", "-") == wanted and value not in (None, ""):
            return str(value)
    return ""
