from __future__ import annotations

import itertools
import re
from typing import Any

from .config import Stage2Config
from .models import Endpoint, Mutation, Param


def _risk_for(endpoint: Endpoint, config: Stage2Config, base: str = "low") -> str:
    if endpoint.method.upper() in set(config.state_changing_methods):
        return "medium" if base == "low" else base
    return base


def _id_re(config: Stage2Config) -> re.Pattern[str]:
    return re.compile(config.id_name_regex, re.I)


def _role_re(config: Stage2Config) -> re.Pattern[str]:
    return re.compile(config.role_name_regex, re.I)


def _value_candidates_for_param(param: Param, config: Stage2Config) -> list[Any]:
    t = param.type.lower()
    id_name_re = _id_re(config)
    values: list[Any] = []
    if "int" in t or id_name_re.search(param.name):
        if config.id_candidates:
            values.extend(config.id_candidates[: config.max_id_candidates])
        else:
            base = None
            if param.example is not None:
                try:
                    base = int(str(param.example))
                except Exception:
                    base = None
            if base is not None:
                values.extend([base + 1, max(1, base - 1)])
            else:
                values.extend(["2", "3"])
    elif "bool" in t:
        values.extend(["false", "true", "0", "1"])
    elif "uuid" in t:
        values.extend(["00000000-0000-4000-8000-000000000002"])
    elif "string" in t:
        values.extend(["", "__alisx_probe__"])
    return list(dict.fromkeys(values))[: config.max_id_candidates]


def _type_confusion_candidates(param: Param) -> list[Any]:
    t = param.type.lower()
    if "int" in t or "float" in t:
        return ["1e4", "0", None, [], {}]
    if "bool" in t:
        return ["true", "0", None]
    if "array" in t:
        return ["string", {}]
    if "object" in t:
        return [[], "string"]
    if "string" in t:
        return [123, None, [], {}]
    return [None]


def _graphql_probe_queries(config: Stage2Config) -> list[str]:
    if config.graphql_probe_queries:
        return config.graphql_probe_queries
    if config.enable_default_graphql_probe and config.default_graphql_probe_query:
        return [config.default_graphql_probe_query]
    return []


def generate_mutations(endpoint: Endpoint, config: Stage2Config) -> list[Mutation]:
    muts: list[Mutation] = []
    counter = itertools.count(1)
    allowed_param_locations = set(config.mutation_param_locations)

    def add(kind: str, param: Param | None, location: str, original: Any, value: Any, executable: bool, reason: str, risk: str = "low", env_flag: str = "") -> None:
        muts.append(Mutation(
            id=f"mut_{endpoint.id}_{next(counter)}".replace(" ", "_").replace("/", "_"),
            endpoint_id=endpoint.id,
            mutation_type=kind,
            parameter=param.name if param else "<endpoint>",
            location=location,
            original_value=original,
            mutated_value=value,
            executable=executable,
            reason=reason,
            risk=risk,
            env_flag=env_flag,
        ))

    if config.enable_id_substitution:
        id_name_re = _id_re(config)
        for p in endpoint.params:
            if p.location in allowed_param_locations and id_name_re.search(p.name):
                for value in _value_candidates_for_param(p, config):
                    add(
                        "id_substitution",
                        p,
                        p.location,
                        p.example,
                        value,
                        config.execute_id_substitution,
                        "ID-like single-parameter substitution",
                        _risk_for(endpoint, config, "low"),
                        "ALISX_STAGE2_EXECUTE_ID_SUBSTITUTION",
                    )

    if config.enable_type_confusion:
        for p in endpoint.params:
            if p.location not in allowed_param_locations:
                continue
            for value in _type_confusion_candidates(p)[: config.max_type_confusion_values_per_param]:
                add(
                    "type_confusion",
                    p,
                    p.location,
                    p.example,
                    value,
                    config.execute_type_confusion,
                    "Single-parameter type-shift mutation",
                    _risk_for(endpoint, config, "low"),
                    "ALISX_STAGE2_EXECUTE_TYPE_CONFUSION",
                )

    if config.enable_param_presence:
        for p in endpoint.params:
            if p.location in set(config.param_presence_locations) and p.required is not True:
                add(
                    "param_presence",
                    p,
                    p.location,
                    p.example,
                    "",
                    config.execute_param_presence,
                    "Single-parameter empty-value presence mutation",
                    _risk_for(endpoint, config, "low"),
                    "ALISX_STAGE2_EXECUTE_PARAM_PRESENCE",
                )

    if config.enable_mass_assignment and endpoint.method.upper() in set(config.mass_assignment_methods):
        role_name_re = _role_re(config)
        inferred = dict(config.mass_assignment_fields)
        for p in endpoint.params:
            if role_name_re.search(p.name):
                if "int" in p.type.lower() or isinstance(p.example, int):
                    inferred.setdefault(p.name, 100)
                    inferred.setdefault(p.name + "_max", 9999)
                else:
                    inferred.setdefault(p.name, "admin")
                    inferred.setdefault(p.name + "_super", "superuser")
        for field, value in list(inferred.items())[: config.max_mass_assignment_fields]:
            add(
                "mass_assignment",
                Param(name=str(field).removesuffix("_max").removesuffix("_super"), location="body", type=type(value).__name__, required="unknown"),
                "body",
                None,
                value,
                config.execute_mass_assignment,
                "Extra/inferred body field from Stage-1 schema or .env",
                "high",
                "ALISX_STAGE2_EXECUTE_MASS_ASSIGNMENT",
            )

    if config.enable_graphql_probing and (endpoint.kind == "graphql" or re.search(config.graphql_endpoint_regex, endpoint.path_template, re.I) or re.search(config.graphql_endpoint_regex, endpoint.raw_url, re.I)):
        for query in _graphql_probe_queries(config):
            add(
                "graphql_probe",
                None,
                "body",
                None,
                query,
                config.execute_graphql_probing,
                "GraphQL probe query controlled by .env",
                "medium",
                "ALISX_STAGE2_EXECUTE_GRAPHQL_PROBING",
            )

    if config.enable_jwt_mutation:
        auth = endpoint.auth_requirements or {}
        headers = " ".join(auth.get("required_headers", []) or []) + " " + " ".join(auth.get("observed_request_headers", []) or [])
        has_auth = "authorization" in headers.lower() or bool(config.authorization_header)
        if has_auth or not config.jwt_mutation_require_auth_evidence:
            for candidate in config.jwt_authorization_candidates[: config.max_mutations_per_endpoint]:
                add(
                    "jwt_authorization_candidate",
                    None,
                    "header",
                    "Authorization",
                    candidate,
                    config.execute_jwt_mutation and bool(candidate),
                    "Authorization header candidate from ALISX_STAGE2_JWT_AUTHORIZATION_CANDIDATES",
                    "high",
                    "ALISX_STAGE2_EXECUTE_JWT_MUTATION",
                )

    if config.enable_bfla_path_variants and config.bfla_path_rewrites:
        for old, new in list(config.bfla_path_rewrites.items())[: config.max_mutations_per_endpoint]:
            if old and old in endpoint.path_template:
                add(
                    "bfla_path_variant",
                    None,
                    "url",
                    old,
                    endpoint.path_template.replace(old, new),
                    config.execute_bfla_path_variants,
                    "Path variant rewrite from ALISX_STAGE2_BFLA_PATH_REWRITES_JSON",
                    "high",
                    "ALISX_STAGE2_EXECUTE_BFLA_PATH_VARIANTS",
                )

    if config.enable_path_fuzzing:
        seeds = []
        for token in re.findall(r"[A-Za-z0-9]{6,}", endpoint.path_template):
            if not token.startswith("{"):
                seeds.append(token)
        limit = min(config.path_fuzz_max_seeds_per_endpoint, config.max_path_fuzz_candidates)
        for seed in seeds[: limit]:
            add(
                "path_fuzz_candidate",
                None,
                "url",
                endpoint.path_template,
                endpoint.path_template.rstrip("/") + "/" + seed,
                config.execute_path_fuzzing,
                "Path candidate derived from observed Stage-1 route tokens",
                "medium",
                "ALISX_STAGE2_EXECUTE_PATH_FUZZING",
            )


    # Auth bypass / downgrade: replay the same endpoint with auth-bearing headers removed.
    # This is the highest value generic check for access-control bugs: if protected data is still returned,
    # the comparator will mark it as a candidate finding.
    if getattr(config, "enable_auth_bypass_checks", True):
        add(
            "auth_bypass_no_credentials",
            None,
            "header_drop",
            "auth_headers",
            list(getattr(config, "auth_bypass_drop_headers", [])),
            getattr(config, "execute_auth_bypass_checks", True),
            "Replay without Cookie/Authorization/CSRF headers; detects missing auth enforcement",
            "high",
            "ALISX_STAGE2_EXECUTE_AUTH_BYPASS_CHECKS",
        )

    # HTTP parameter pollution: append duplicate query parameters rather than replacing only one value.
    # Useful for backend/frontend parser confusion and authorization filter bypasses.
    if getattr(config, "enable_param_pollution", True):
        for p in endpoint.params:
            if p.location == "query":
                for value in list(getattr(config, "param_pollution_values", []))[:3]:
                    add(
                        "param_pollution_duplicate",
                        p,
                        "query_append",
                        p.example,
                        value,
                        getattr(config, "execute_param_pollution", True),
                        "Duplicate query parameter appended to test parser/authorization ambiguity",
                        _risk_for(endpoint, config, "medium"),
                        "ALISX_STAGE2_EXECUTE_PARAM_POLLUTION",
                    )

    # Method override checks: many frameworks honor X-HTTP-Method-Override or _method-style semantics.
    # This does not change the actual HTTP method; it tests server-side override handling.
    if getattr(config, "enable_method_override", True):
        for value in list(getattr(config, "method_override_values", [])):
            if value and value != endpoint.method.upper():
                add(
                    "method_override_header",
                    None,
                    "header",
                    "X-HTTP-Method-Override",
                    value,
                    getattr(config, "execute_method_override", True),
                    "X-HTTP-Method-Override header probes hidden verb routing",
                    "medium" if value in {"GET", "HEAD", "OPTIONS"} else "high",
                    "ALISX_STAGE2_EXECUTE_METHOD_OVERRIDE",
                )
                break

    # CORS probe: sends a hostile Origin and comparator checks ACAO/ACAC headers.
    if getattr(config, "enable_cors_probe", True):
        origin = str(getattr(config, "cors_probe_origin", "https://evil.example") or "https://evil.example")
        add(
            "cors_probe_origin",
            None,
            "header",
            "Origin",
            origin,
            getattr(config, "execute_cors_probe", True),
            "Hostile Origin header to detect credentialed permissive CORS",
            "medium",
            "ALISX_STAGE2_EXECUTE_CORS_PROBE",
        )

    # Keep vulnerability-signal mutations inside the per-endpoint cap.
    priority = {
        "auth_bypass_no_credentials": 0,
        "graphql_probe": 1,
        "cors_probe_origin": 2,
        "id_substitution": 3,
        "mass_assignment": 4,
        "bfla_path_variant": 5,
        "method_override_header": 6,
        "param_pollution_duplicate": 7,
        "type_confusion": 8,
        "param_presence": 9,
        "jwt_authorization_candidate": 10,
        "path_fuzz_candidate": 11,
    }
    muts.sort(key=lambda m: priority.get(m.mutation_type, 99))
    return muts[: config.max_mutations_per_endpoint]
