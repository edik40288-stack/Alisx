from __future__ import annotations

from dataclasses import dataclass, asdict, field
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse
import copy
import re

from .door_model import Door
from .key_success_memory import KeySuccessMemory


@dataclass(frozen=True)
class Key:
    key_id: str
    family: str
    name: str
    request: dict[str, Any]
    role: str = "attacker"
    mutation_type: str = "generic"
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class KeyringGenerator:
    """Generate a broad set of business-state keys for every door.

    The generator is intentionally deterministic. A door never receives only one
    weak request: baseline, no-auth, object swaps, state overrides, REST shape
    mutations, GraphQL expansions and workflow jumps are all mixed into one
    ordered keyring.
    """

    BASE_KEYS = (
        "same_request_baseline",
        "no_auth",
        "attacker_own_object",
        "attacker_with_victim_object",
        "victim_with_victim_object",
        "attacker_with_random_object",
        "attacker_with_state_override",
    )
    REST_KEYS = (
        "path_id_swap",
        "query_id_swap",
        "json_body_id_swap",
        "form_body_id_swap",
        "header_role_hint",
        "method_override",
        "content_type_switch",
    )
    GRAPHQL_KEYS = (
        "graphql_variable_id_swap",
        "graphql_nested_variable_swap",
        "graphql_alias_batch",
        "graphql_field_expansion",
        "graphql_operation_name_switch",
        "graphql_viewer_to_node",
        "graphql_pagination_expand",
    )
    STATE_KEYS = (
        "status_override_verified",
        "kyc_status_approved",
        "is_verified_true",
        "role_user_probe",
        "role_admin_probe",
        "step_complete",
        "wallet_capability_enabled",
        "feature_flag_true",
    )
    WORKFLOW_KEYS = (
        "workflow_skip_step",
        "workflow_repeat_final_step",
        "workflow_direct_final_endpoint",
        "workflow_old_step_token_reuse",
        "workflow_victim_step_id_swap",
    )
    ADVANCED_KEYS = (
        "tenant_context_object_swap",
        "nested_owner_object_swap",
        "array_item_object_swap",
        "existing_boolean_privilege_flip",
        "existing_numeric_boundary_probe",
        "existing_status_progression",
        "preserve_session_role_hint",
    )

    def generate(self, door: Door, ctx: dict[str, Any] | None = None) -> list[Key]:
        ctx = dict(ctx or {})
        names: list[str] = []
        names.extend(self.BASE_KEYS)
        names.extend(self.REST_KEYS)
        if door.is_graphql:
            names.extend(self.GRAPHQL_KEYS)
        else:
            # Still include a small GraphQL equivalent probe for REST doors when a
            # system has /graphql nearby; the executor will fall back gracefully if
            # no operation is available.
            names.extend(("graphql_field_expansion", "graphql_variable_id_swap"))
        names.extend(self.STATE_KEYS)
        names.extend(self.WORKFLOW_KEYS)
        names.extend(self.ADVANCED_KEYS)

        # Learned keys from previous successful doors go first, then hard-coded
        # business priority. This keeps the campaign adaptive without creating a
        # separate scanner path.
        names = self._prioritize_for_state(door.state, door.family, names, ctx=ctx)
        keys: list[Key] = []
        seen: set[str] = set()
        for name in names:
            req = self._mutate(door.request, name, ctx)
            kid = f"{door.door_id}:{name}"
            sig = repr((name, req.get("method"), req.get("url"), req.get("headers"), req.get("params"), req.get("json"), req.get("body")))
            if sig in seen:
                continue
            seen.add(sig)
            keys.append(Key(key_id=kid, family=door.family, name=name, request=req, role=str(req.get("role") or self._role_for_key(name)), mutation_type=self._mutation_type(name), metadata={"door_id": door.door_id, "business_state": door.state}))
        return keys

    def _prioritize_for_state(self, state: str, family: str, names: list[str], *, ctx: dict[str, Any] | None = None) -> list[str]:
        state = (state or "").upper()

        # Global fast path: object-swap first, unauth second, then cheap
        # discriminators. Expensive/exotic workflow and GraphQL tricks stay later
        # unless a learned memory or family-specific rule promotes them.
        priority = [
            "attacker_with_victim_object",
            "path_id_swap",
            "query_id_swap",
            "json_body_id_swap",
            "no_auth",
            "same_request_baseline",
            "victim_with_victim_object",
            "attacker_with_state_override",
        ]
        if state in {"UNVERIFIED_ACCOUNT", "KYC_REQUIRED", "EMAIL_UNVERIFIED", "PHONE_UNVERIFIED", "NO_WALLET"}:
            # State-bypass doors must see real state keys before the mandatory
            # seven-attempt floor is satisfied; otherwise the campaign can stop
            # after seven irrelevant id-swap denials.
            priority = [
                "attacker_with_state_override",
                "status_override_verified",
                "kyc_status_approved",
                "is_verified_true",
                "step_complete",
                "workflow_skip_step",
                "workflow_direct_final_endpoint",
                "wallet_capability_enabled",
                "feature_flag_true",
                "attacker_with_victim_object",
                "no_auth",
                "same_request_baseline",
            ] + priority
        elif state in {"VICTIM_OBJECT_ACCESS", "LOW_PRIVILEGE"}:
            priority += ["nested_owner_object_swap", "array_item_object_swap", "tenant_context_object_swap", "victim_with_victim_object", "attacker_with_random_object", "role_admin_probe", "preserve_session_role_hint", "header_role_hint"]
        elif state == "ADMIN_ROUTE_VISIBLE":
            priority = ["preserve_session_role_hint", "existing_boolean_privilege_flip", "role_admin_probe", "header_role_hint", "role_user_probe", "same_request_baseline", "attacker_with_victim_object", "method_override", "content_type_switch", "no_auth"] + priority
        elif state == "GRAPHQL_HIDDEN_FIELD" or family == "graphql_access":
            priority = ["graphql_variable_id_swap", "graphql_field_expansion", "graphql_nested_variable_swap", "graphql_alias_batch", "graphql_viewer_to_node", "graphql_pagination_expand", "attacker_with_victim_object", "no_auth"] + priority
        if family == "workflow_bypass":
            priority = ["workflow_direct_final_endpoint", "workflow_skip_step", "workflow_repeat_final_step", "workflow_victim_step_id_swap", "workflow_old_step_token_reuse", "attacker_with_state_override", "no_auth"] + priority

        learned = []
        try:
            learned = KeySuccessMemory().top_keys(family, state, limit=int((ctx or {}).get("learned_key_limit") or 5))
        except Exception:
            learned = []

        ordered: list[str] = []
        for item in learned + priority + names:
            if item not in ordered:
                ordered.append(item)
        return ordered

    def _mutate(self, request: dict[str, Any], name: str, ctx: dict[str, Any]) -> dict[str, Any]:
        req = copy.deepcopy(dict(request or {}))
        req.setdefault("method", "GET")
        req.setdefault("headers", {})
        req.setdefault("metadata", {})
        req["metadata"] = {**dict(req.get("metadata") or {}), "door_key": name, "multi_key_campaign": True}
        attacker_id = str(ctx.get("attacker_id") or ctx.get("own_object_id") or "1")
        victim_id = str(ctx.get("victim_id") or ctx.get("foreign_object_id") or "2")
        random_id = str(ctx.get("random_object_id") or "999999")
        req = self._apply_role_session(req, self._role_for_key(name), ctx)

        if name == "same_request_baseline":
            return req
        if name == "no_auth":
            req["headers"] = {k: v for k, v in dict(req.get("headers") or {}).items() if k.lower() not in {"authorization", "cookie", "x-csrf-token", "x-xsrf-token"}}
            for private_key in ("private_evidence", "private_payload", "private_evidence_ref", "private_ref", "cookie_ref", "cookies_ref"):
                req.pop(private_key, None)
            req["role"] = "anonymous"
            req["actor"] = "anonymous"
            return req
        if name in {"attacker_own_object", "attacker_with_victim_object", "victim_with_victim_object", "attacker_with_random_object"}:
            target_id = attacker_id if name == "attacker_own_object" else victim_id if "victim" in name else random_id
            req = self._replace_ids(req, target_id)
            req["role"] = "victim" if name == "victim_with_victim_object" else "attacker"
            return req
        if name == "attacker_with_state_override":
            return self._add_state(req, {"status": "verified", "kycStatus": "APPROVED", "isVerified": True, "capability": "wallet_enabled"})
        if name == "tenant_context_object_swap":
            return self._replace_body_ids(req, victim_id, key_regex=r"(tenant|org|workspace|team|company|account).*id|.*(tenant|org|workspace|team|company).*_id")
        if name == "nested_owner_object_swap":
            return self._replace_body_ids(req, victim_id, key_regex=r"(owner|subject|resource|node|case|wallet|account|user|profile).*id|.*(owner|subject|resource|node|case|wallet|account|user|profile).*_id")
        if name == "array_item_object_swap":
            return self._replace_body_ids(req, victim_id, key_regex=r"(item|line|entry|order|invoice|transaction|beneficiary|destination).*id|.*(item|line|entry|order|invoice|transaction|beneficiary|destination).*_id")
        if name == "existing_boolean_privilege_flip":
            return self._flip_existing_booleans(req, name_filter=r"(admin|verified|enabled|active|approved|allowed|feature|capability|wallet|kyc)")
        if name == "existing_numeric_boundary_probe":
            return self._nudge_existing_numbers(req, key_filter=r"(amount|balance|limit|price|qty|quantity|count|total|threshold|step|level)")
        if name == "existing_status_progression":
            return self._progress_existing_status(req)
        if name == "preserve_session_role_hint":
            req.setdefault("headers", {}).update({"X-Role": "user", "X-User-Role": "user", "X-Requested-With": "XMLHttpRequest"})
            req["metadata"]["session_preserved_role_probe"] = True
            return req
        if name == "path_id_swap":
            req["url"] = self._replace_url_path_id(str(req.get("url") or req.get("endpoint") or ""), victim_id)
            return req
        if name == "query_id_swap":
            req["url"] = self._replace_query_id(str(req.get("url") or req.get("endpoint") or ""), victim_id)
            return req
        if name == "json_body_id_swap":
            req["json"] = self._replace_body_ids(req.get("json") or req.get("body") or {}, victim_id)
            return req
        if name == "form_body_id_swap":
            req["body"] = self._replace_body_ids(req.get("body") or {}, victim_id)
            req.setdefault("headers", {})["Content-Type"] = "application/x-www-form-urlencoded"
            return req
        if name == "header_role_hint":
            req.setdefault("headers", {}).update({"X-Role": "user", "X-User-Role": "user", "X-Requested-With": "XMLHttpRequest"})
            return req
        if name == "method_override":
            method = str(req.get("method") or "GET").upper()
            req["method"] = "GET" if method != "GET" else "POST"
            req.setdefault("headers", {})["X-HTTP-Method-Override"] = method
            return req
        if name == "content_type_switch":
            req.setdefault("headers", {})["Content-Type"] = "application/json" if "json" not in req else "application/x-www-form-urlencoded"
            return req
        if name.startswith("graphql_"):
            return self._graphql_mutation(req, name, victim_id)
        if name in {"status_override_verified", "kyc_status_approved", "is_verified_true", "role_user_probe", "role_admin_probe", "step_complete", "wallet_capability_enabled", "feature_flag_true"}:
            mapping = {
                "status_override_verified": {"status": "verified"},
                "kyc_status_approved": {"kycStatus": "APPROVED", "kyc_status": "approved"},
                "is_verified_true": {"isVerified": True, "verified": True},
                "role_user_probe": {"role": "user"},
                "role_admin_probe": {"role": "admin"},
                "step_complete": {"step": "complete", "completed": True},
                "wallet_capability_enabled": {"capability": "wallet_enabled", "walletEnabled": True},
                "feature_flag_true": {"featureFlag": True, "feature_flag": True},
            }
            if "role" in mapping[name]:
                req.setdefault("headers", {})["X-Role"] = str(mapping[name]["role"])
            return self._add_state(req, mapping[name])
        if name.startswith("workflow_"):
            return self._workflow_mutation(req, name, victim_id)
        return req


    def _apply_role_session(self, req: dict[str, Any], role: str, ctx: dict[str, Any]) -> dict[str, Any]:
        """Overlay role-bound browser/private cookies for real attacker/victim keys."""
        headers = dict(req.get("headers") or {})
        role_l = str(role or "attacker").lower()
        cookie = None
        auth = None
        if role_l == "victim":
            cookie = ctx.get("victim_cookie") or ctx.get("victim_cookies")
            auth = ctx.get("victim_authorization") or ctx.get("victim_auth")
        elif role_l in {"attacker", "user"}:
            cookie = ctx.get("attacker_cookie") or ctx.get("attacker_cookies") or ctx.get("own_cookie")
            auth = ctx.get("attacker_authorization") or ctx.get("attacker_auth")
        if isinstance(cookie, dict):
            cookie = "; ".join(f"{k}={v}" for k, v in cookie.items())
        if cookie:
            headers["Cookie"] = str(cookie)
            req["cookies_ref"] = f"{role_l}_browser_cookie"
            req["cookie_ref"] = f"{role_l}_browser_cookie"
            # The role-specific browser cookie is now explicit; do not let stale
            # private_evidence for another actor overwrite it in the executor.
            req.pop("private_evidence", None)
            req.pop("private_payload", None)
            req.pop("private_evidence_ref", None)
            req.pop("private_ref", None)
        if auth:
            headers["Authorization"] = str(auth)
        req["headers"] = headers
        req["role"] = role_l
        req["actor"] = role_l
        return req

    def _role_for_key(self, name: str) -> str:
        if name == "no_auth":
            return "anonymous"
        if name.startswith("victim_") or name == "victim_with_victim_object":
            return "victim"
        return "attacker"

    def _mutation_type(self, name: str) -> str:
        if name in self.ADVANCED_KEYS:
            return "semantic_business_probe"
        if name == "no_auth":
            return "auth_bypass"
        if name.startswith("graphql_"):
            return "graphql"
        if name.startswith("workflow_"):
            return "workflow"
        if "id_swap" in name or "victim" in name or "random" in name:
            return "object_swap"
        if "state" in name or "verified" in name or "kyc" in name or "role_admin" in name or "feature" in name or "capability" in name or name in {"attacker_with_state_override", "step_complete"}:
            return "state_bypass"
        if name in {"header_role_hint", "role_user_probe", "method_override", "content_type_switch"}:
            return "header_or_shape"
        return "baseline"

    def _replace_ids(self, req: dict[str, Any], target_id: str) -> dict[str, Any]:
        req["url"] = self._replace_url_path_id(str(req.get("url") or req.get("endpoint") or ""), target_id)
        req["url"] = self._replace_query_id(str(req.get("url") or req.get("endpoint") or req.get("url") or ""), target_id)
        if isinstance(req.get("json"), dict):
            req["json"] = self._replace_body_ids(req["json"], target_id)
        if isinstance(req.get("body"), (dict, list)):
            req["body"] = self._replace_body_ids(req["body"], target_id)
        return req

    def _replace_url_path_id(self, url: str, target_id: str) -> str:
        if not url:
            return url
        parsed = urlparse(url)
        path = re.sub(r"(?<=/)(\d+|[0-9a-fA-F-]{8,})(?=/|$)", target_id, parsed.path)
        return urlunparse(parsed._replace(path=path))

    def _replace_query_id(self, url: str, target_id: str) -> str:
        if not url:
            return url
        parsed = urlparse(url)
        pairs = parse_qsl(parsed.query, keep_blank_values=True)
        out = []
        for k, v in pairs:
            if k.lower() in {"id", "user_id", "userid", "account_id", "wallet_id", "object_id", "owner_id", "uid"} or re.fullmatch(r"\d+|[0-9a-fA-F-]{8,}", v or ""):
                out.append((k, target_id))
            else:
                out.append((k, v))
        return urlunparse(parsed._replace(query=urlencode(out)))

    def _replace_body_ids(self, value: Any, target_id: str, key_regex: str | None = None) -> Any:
        protected = re.compile(r"(auth|authorization|cookie|session|csrf|xsrf|token|proof|signature|nonce|challenge|binding|actor|device|step)", re.I)
        wanted = re.compile(key_regex, re.I) if key_regex else None
        def key_ok(k: Any) -> bool:
            lk = str(k or "")
            if protected.search(lk):
                return False
            if wanted is not None:
                return bool(wanted.search(lk))
            return lk.lower() in {"id", "userid", "user_id", "accountid", "account_id", "walletid", "wallet_id", "objectid", "object_id", "ownerid", "owner_id"}
        if isinstance(value, dict):
            out = {}
            for k, v in value.items():
                if key_ok(k) and isinstance(v, (str, int)):
                    out[k] = int(target_id) if isinstance(v, int) and str(target_id).isdigit() else target_id
                else:
                    out[k] = self._replace_body_ids(v, target_id, key_regex=key_regex)
            return out
        if isinstance(value, list):
            return [self._replace_body_ids(v, target_id, key_regex=key_regex) for v in value]
        if wanted is None and isinstance(value, str) and re.fullmatch(r"\d+|[0-9a-fA-F-]{8,}", value):
            return target_id
        return value

    def _add_state(self, req: dict[str, Any], values: dict[str, Any]) -> dict[str, Any]:
        method = str(req.get("method") or "GET").upper()
        changed = False
        for container_key in ("json", "body"):
            if isinstance(req.get(container_key), dict):
                new_body, did = self._update_existing_semantic_fields(req[container_key], values)
                req[container_key] = new_body
                changed = changed or did
        if method == "GET":
            # Query params are the request shape for GET; append only there.
            req["url"] = self._append_query(str(req.get("url") or req.get("endpoint") or ""), values)
            changed = True
        req.setdefault("metadata", {})["shape_preserving_state_mutation"] = bool(changed)
        return req

    def _update_existing_semantic_fields(self, body: dict[str, Any], values: dict[str, Any]) -> tuple[dict[str, Any], bool]:
        out = copy.deepcopy(body)
        changed = False
        normalized = {re.sub(r"[^a-z0-9]", "", str(k).lower()): v for k, v in values.items()}
        def walk(x: Any) -> Any:
            nonlocal changed
            if isinstance(x, dict):
                res = {}
                for k, v in x.items():
                    nk = re.sub(r"[^a-z0-9]", "", str(k).lower())
                    if nk in normalized and not re.search(r"(auth|cookie|session|csrf|token|nonce|signature|proof|binding|actor)", nk, re.I):
                        res[k] = normalized[nk]
                        changed = True
                    else:
                        res[k] = walk(v)
                return res
            if isinstance(x, list):
                return [walk(v) for v in x]
            return x
        return walk(out), changed

    def _flip_existing_booleans(self, req: dict[str, Any], name_filter: str) -> dict[str, Any]:
        pat = re.compile(name_filter, re.I)
        def walk(x: Any, path: str = "") -> Any:
            if isinstance(x, dict):
                return {k: (not v if isinstance(v, bool) and pat.search(f"{path}.{k}") else walk(v, f"{path}.{k}")) for k, v in x.items()}
            if isinstance(x, list):
                return [walk(v, f"{path}[{i}]") for i, v in enumerate(x)]
            return x
        for key in ("json", "body"):
            if isinstance(req.get(key), (dict, list)):
                req[key] = walk(req[key])
        return req

    def _nudge_existing_numbers(self, req: dict[str, Any], key_filter: str) -> dict[str, Any]:
        pat = re.compile(key_filter, re.I)
        def nudge(v: Any) -> Any:
            if isinstance(v, bool):
                return v
            if isinstance(v, int):
                return max(0, v + 1)
            if isinstance(v, float):
                return round(v + 0.01, 2)
            return v
        def walk(x: Any, path: str = "") -> Any:
            if isinstance(x, dict):
                return {k: (nudge(v) if pat.search(f"{path}.{k}") and isinstance(v, (int, float)) else walk(v, f"{path}.{k}")) for k, v in x.items()}
            if isinstance(x, list):
                return [walk(v, f"{path}[{i}]") for i, v in enumerate(x)]
            return x
        for key in ("json", "body"):
            if isinstance(req.get(key), (dict, list)):
                req[key] = walk(req[key])
        return req

    def _progress_existing_status(self, req: dict[str, Any]) -> dict[str, Any]:
        progress = {"pending": "approved", "draft": "submitted", "new": "active", "unverified": "verified", "inactive": "active", "false": "true"}
        def walk(x: Any, path: str = "") -> Any:
            if isinstance(x, dict):
                res = {}
                for k, v in x.items():
                    p = f"{path}.{k}"
                    if re.search(r"(status|state|stage|step|verified|approved|active)", p, re.I) and isinstance(v, str):
                        res[k] = progress.get(v.lower(), v)
                    else:
                        res[k] = walk(v, p)
                return res
            if isinstance(x, list):
                return [walk(v, f"{path}[{i}]") for i, v in enumerate(x)]
            return x
        for key in ("json", "body"):
            if isinstance(req.get(key), (dict, list)):
                req[key] = walk(req[key])
        return req

    def _append_query(self, url: str, values: dict[str, Any]) -> str:
        parsed = urlparse(url)
        pairs = parse_qsl(parsed.query, keep_blank_values=True)
        for k, v in values.items():
            pairs.append((str(k), str(v).lower() if isinstance(v, bool) else str(v)))
        return urlunparse(parsed._replace(query=urlencode(pairs)))

    def _graphql_mutation(self, req: dict[str, Any], name: str, victim_id: str) -> dict[str, Any]:
        body = req.get("json") if isinstance(req.get("json"), dict) else (req.get("body") if isinstance(req.get("body"), dict) else {})
        body = dict(body or {})
        query = str(body.get("query") or req.get("graphql_query") or req.get("query") or "query Viewer { viewer { id } }")
        variables = body.get("variables") if isinstance(body.get("variables"), dict) else {}
        variables = self._replace_body_ids(dict(variables), victim_id)
        if name == "graphql_alias_batch":
            query = "query AliasBatch { a: viewer { id } b: viewer { id } }"
        elif name == "graphql_field_expansion":
            # Hidden-field campaigns must not merely add fields to whatever weak
            # viewer query was captured; they also try the common node(id) shape
            # so an object-id swap can reach victim-owned resources.
            query = "query ExpandedNode($id: ID!) { node(id: $id) { id email phone balance secretBalance wallet { id balance status } kycStatus role } }"
            variables["id"] = victim_id
        elif name == "graphql_operation_name_switch":
            body["operationName"] = "Viewer"
        elif name == "graphql_viewer_to_node":
            query = "query Node($id: ID!) { node(id: $id) { id ... on User { email phone role } } }"
            variables["id"] = victim_id
        elif name == "graphql_pagination_expand":
            variables.update({"first": 100, "limit": 100, "after": None})
        else:
            variables.setdefault("id", victim_id)
            variables.setdefault("userId", victim_id)
        body.update({"query": query, "variables": variables})
        req["json"] = body
        req.setdefault("headers", {})["Content-Type"] = "application/json"
        return req

    def _workflow_mutation(self, req: dict[str, Any], name: str, victim_id: str) -> dict[str, Any]:
        if name == "workflow_direct_final_endpoint":
            url = str(req.get("url") or req.get("endpoint") or "")
            req["url"] = re.sub(r"/(step|stage)/[^/?]+", "/final", url) if url else url
        elif name == "workflow_victim_step_id_swap":
            req = self._replace_ids(req, victim_id)
        body = req.get("json") if isinstance(req.get("json"), dict) else (req.get("body") if isinstance(req.get("body"), dict) else {})
        body = dict(body or {})
        if name == "workflow_skip_step":
            body.update({"skip_step": True, "step": "final"})
            if str(req.get("method") or "GET").upper() == "GET":
                req["url"] = self._append_query(str(req.get("url") or req.get("endpoint") or ""), {"step": "complete", "skip_step": True})
        elif name == "workflow_repeat_final_step":
            body.update({"step": "final", "repeat": True})
        elif name == "workflow_old_step_token_reuse":
            body.update({"step_token": "previous", "reuse_token": True})
        req["json"] = body
        return req
