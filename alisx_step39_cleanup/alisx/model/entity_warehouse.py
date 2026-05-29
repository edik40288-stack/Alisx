from __future__ import annotations

"""Entity Warehouse 2.0 for ALISX.

Typed entity artifacts for forced-owner probe planning.  This module is a model
layer: it extracts and groups candidate object identifiers, but it does not
execute probes and it is not a decision source.
"""

import json
import re
import time
from dataclasses import dataclass, field
from typing import Any, Iterable

UUID_RE = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
NUMERIC_ID_RE = re.compile(r"(?<!\d)\d{5,}(?!\d)")
OPAQUE_ID_RE = re.compile(r"\b(?:usr|user|acct|account|wallet|kyc|sess|session|api[_-]?key|order|txn|transaction|invoice|affiliate|profile|tenant|org)[_-][A-Za-z0-9_-]{3,}\b", re.I)

KEY_TYPE_MAP = {
    "id": "object_id",
    "uuid": "uuid",
    "user_id": "user_id",
    "userid": "user_id",
    "userId": "user_id",
    "account_id": "account_id",
    "accountId": "account_id",
    "profile_id": "profile_id",
    "profileId": "profile_id",
    "wallet_id": "wallet_id",
    "walletId": "wallet_id",
    "kyc_id": "kyc_id",
    "kycId": "kyc_id",
    "invoice_id": "invoice_id",
    "invoiceId": "invoice_id",
    "session_id": "session_id",
    "sessionId": "session_id",
    "api_key_id": "api_key_id",
    "apiKeyId": "api_key_id",
    "order_id": "order_id",
    "orderId": "order_id",
    "transaction_id": "transaction_id",
    "transactionId": "transaction_id",
    "txn_id": "transaction_id",
    "txnId": "transaction_id",
    "affiliate_id": "affiliate_id",
    "affiliateId": "affiliate_id",
    "email": "email",
    "owner_id": "user_id",
    "ownerId": "user_id",
    "tenant_id": "tenant_id",
    "tenantId": "tenant_id",
    "org_id": "org_id",
    "orgId": "org_id",
    "organization_id": "org_id",
    "organizationId": "org_id",
}

SENSITIVE_BY_TYPE = {
    "wallet_id": "financial_object",
    "transaction_id": "financial_object",
    "invoice_id": "financial_object",
    "account_id": "account_object",
    "api_key_id": "secret_reference",
    "session_id": "session_reference",
    "kyc_id": "identity_object",
    "email": "personal_identifier",
    "tenant_id": "tenant_marker",
    "org_id": "tenant_marker",
}


@dataclass(frozen=True)
class EntityArtifact:
    value: str
    type: str
    owner_role: str = "unknown"
    source_request: str | None = None
    source_response: str | None = None
    confidence: float = 0.5
    safe_to_force: bool = True
    sensitive_class: str = "generic_object"
    source_path: str | None = None
    owner_markers: list[str] = field(default_factory=list)
    tenant_markers: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)
    first_seen: float = field(default_factory=time.time)

    def to_dict(self) -> dict[str, Any]:
        return {
            "value": self.value,
            "type": self.type,
            "owner": self.owner_role,
            "owner_role": self.owner_role,
            "source_request": self.source_request,
            "source_response": self.source_response,
            "confidence": round(float(self.confidence), 4),
            "safe_to_force": bool(self.safe_to_force),
            "sensitive_class": self.sensitive_class,
            "source_path": self.source_path,
            "owner_markers": list(self.owner_markers),
            "tenant_markers": list(self.tenant_markers),
            "metadata": dict(self.metadata),
            "first_seen": self.first_seen,
        }


class EntityWarehouse20:
    def __init__(self, *, email_force_whitelist: Iterable[str] | None = None) -> None:
        self.email_force_whitelist = {x.lower() for x in email_force_whitelist or []}
        self._entities: dict[tuple[str, str, str], EntityArtifact] = {}

    def add_many_from_requests(self, requests: Iterable[dict[str, Any]]) -> list[EntityArtifact]:
        for request in requests:
            self.add_from_request(request)
        return self.all()

    def add_from_request(self, request: dict[str, Any]) -> list[EntityArtifact]:
        role = _request_role(request)
        source_request = str(request.get("id") or request.get("request_id") or request.get("source_artifact") or request.get("url") or "request")
        source_response = str(request.get("response_id") or source_request)
        extracted: list[EntityArtifact] = []
        owner_markers, tenant_markers = _request_markers(request)

        roots = [
            ("url", request.get("url") or request.get("endpoint") or ""),
            ("body", request.get("json") if "json" in request else request.get("body")),
            ("response", request.get("response_body") or request.get("response") or request.get("response_json")),
        ]
        for root_name, payload in roots:
            for path, key, value in _walk_values(payload, root=root_name):
                extracted.extend(self._artifacts_from_value(
                    value=value,
                    key=key,
                    path=path,
                    role=role,
                    source_request=source_request,
                    source_response=source_response if root_name == "response" else None,
                    owner_markers=owner_markers,
                    tenant_markers=tenant_markers,
                ))

        # GraphQL variables are first-class bindings for forced-owner probes.
        gql = _graphql_payload(request)
        variables = gql.get("variables") if isinstance(gql, dict) else None
        if isinstance(variables, dict):
            for path, key, value in _walk_values(variables, root="graphql.variables"):
                extracted.extend(self._artifacts_from_value(
                    value=value,
                    key=key,
                    path=path,
                    role=role,
                    source_request=source_request,
                    source_response=None,
                    owner_markers=owner_markers,
                    tenant_markers=tenant_markers,
                    metadata={"graphql_variable": True, "operationName": gql.get("operationName")},
                ))

        for entity in extracted:
            self._upsert(entity)
        return extracted

    def all(self) -> list[EntityArtifact]:
        return sorted(self._entities.values(), key=lambda e: (e.owner_role, e.type, -e.confidence, e.value))

    def groups(self) -> dict[str, list[dict[str, Any]]]:
        groups = {
            "attacker_entities": [],
            "victim_entities": [],
            "shared_entities": [],
            "unknown_entities": [],
        }
        by_value_type: dict[tuple[str, str], list[EntityArtifact]] = {}
        for entity in self._entities.values():
            by_value_type.setdefault((entity.value, entity.type), []).append(entity)
        shared_keys = {key for key, values in by_value_type.items() if {v.owner_role for v in values} >= {"attacker", "victim"}}
        for entity in self.all():
            item = entity.to_dict()
            if (entity.value, entity.type) in shared_keys:
                groups["shared_entities"].append(item)
            elif entity.owner_role == "attacker":
                groups["attacker_entities"].append(item)
            elif entity.owner_role == "victim":
                groups["victim_entities"].append(item)
            else:
                groups["unknown_entities"].append(item)
        return groups

    def export(self) -> dict[str, Any]:
        entities = [e.to_dict() for e in self.all()]
        return {
            "entities": entities,
            "groups": self.groups(),
            "metrics": {
                "entity_count": len(entities),
                "safe_to_force_count": sum(1 for e in entities if e["safe_to_force"]),
                "email_force_blocked_count": sum(1 for e in entities if e["type"] == "email" and not e["safe_to_force"]),
            },
        }

    def _upsert(self, entity: EntityArtifact) -> None:
        key = (entity.value, entity.type, entity.owner_role)
        old = self._entities.get(key)
        if old is None or entity.confidence >= old.confidence:
            self._entities[key] = entity

    def _artifacts_from_value(
        self,
        *,
        value: Any,
        key: str | None,
        path: str,
        role: str,
        source_request: str,
        source_response: str | None,
        owner_markers: list[str],
        tenant_markers: list[str],
        metadata: dict[str, Any] | None = None,
    ) -> list[EntityArtifact]:
        if value is None or isinstance(value, bool):
            return []
        values: list[tuple[str, str]] = []
        key_type = _type_from_key(key)
        scalar = str(value)
        if key_type and _looks_like_entity_value(scalar):
            values.append((scalar, key_type))
        if isinstance(value, str):
            values.extend(_regex_entities(value))
        elif isinstance(value, int) and len(str(abs(value))) >= 5:
            values.append((str(value), key_type or "numeric_id"))

        out: list[EntityArtifact] = []
        seen: set[tuple[str, str]] = set()
        for raw, entity_type in values:
            raw = raw.strip()
            if not raw or len(raw) > 256:
                continue
            etype = _normalize_type(entity_type, raw)
            pair = (raw, etype)
            if pair in seen:
                continue
            seen.add(pair)
            safe_to_force = _safe_to_force(raw, etype, self.email_force_whitelist)
            out.append(EntityArtifact(
                value=raw,
                type=etype,
                owner_role=role,
                source_request=source_request,
                source_response=source_response,
                confidence=_confidence(etype, key, path, role),
                safe_to_force=safe_to_force,
                sensitive_class=SENSITIVE_BY_TYPE.get(etype, "generic_object"),
                source_path=path,
                owner_markers=owner_markers,
                tenant_markers=tenant_markers,
                metadata=dict(metadata or {}),
            ))
        return out


def _request_role(request: dict[str, Any]) -> str:
    # ``owner`` was used by older fixtures as a role alias, but live artifacts can
    # also use it for the concrete object owner id.  Treat owner as a role only
    # when it explicitly names an actor class.
    for candidate in (
        request.get("role"),
        request.get("capture_role"),
        request.get("owner_role"),
        (request.get("capture_context") or {}).get("role"),
        request.get("owner"),
    ):
        text = str(candidate or "").strip().lower()
        if text in {"attacker", "victim", "anonymous", "bad_auth"}:
            return text
        if "attacker" in text:
            return "attacker"
        if "victim" in text:
            return "victim"
    return "unknown"


def build_entity_warehouse(requests: Iterable[dict[str, Any]], *, email_force_whitelist: Iterable[str] | None = None) -> dict[str, Any]:
    warehouse = EntityWarehouse20(email_force_whitelist=email_force_whitelist)
    warehouse.add_many_from_requests(requests)
    return warehouse.export()


def _walk_values(payload: Any, *, root: str) -> Iterable[tuple[str, str | None, Any]]:
    if payload is None:
        return
    if isinstance(payload, str):
        try:
            decoded = json.loads(payload)
        except Exception:
            yield root, None, payload
            return
        payload = decoded
    if isinstance(payload, dict):
        for key, value in payload.items():
            child = f"{root}.{key}"
            yield child, str(key), value
            yield from _walk_values(value, root=child)
    elif isinstance(payload, list):
        for idx, item in enumerate(payload):
            yield from _walk_values(item, root=f"{root}[{idx}]")
    else:
        yield root, None, payload


def _graphql_payload(request: dict[str, Any]) -> dict[str, Any]:
    body = request.get("json") or request.get("body") or request.get("graphql") or {}
    if isinstance(body, str):
        try:
            body = json.loads(body)
        except Exception:
            return {}
    return body if isinstance(body, dict) and ("query" in body or "operationName" in body or "variables" in body) else {}


def _request_markers(request: dict[str, Any]) -> tuple[list[str], list[str]]:
    owner: list[str] = []
    tenant: list[str] = []
    for path, key, value in _walk_values(request, root="request"):
        etype = _type_from_key(key)
        if not etype:
            continue
        text = str(value)
        if etype in {"user_id", "account_id", "profile_id"} and _looks_like_entity_value(text):
            owner.append(text)
        if etype in {"tenant_id", "org_id"} and _looks_like_entity_value(text):
            tenant.append(text)
    return _dedupe(owner)[:20], _dedupe(tenant)[:20]


def _type_from_key(key: str | None) -> str | None:
    if not key:
        return None
    if key in KEY_TYPE_MAP:
        return KEY_TYPE_MAP[key]
    snake = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", key).lower()
    return KEY_TYPE_MAP.get(snake)


def _looks_like_entity_value(value: str) -> bool:
    if not value or len(value) > 256:
        return False
    if value.lower().startswith(("http://", "https://", "bearer ", "eyj")):
        return False
    return bool(UUID_RE.search(value) or EMAIL_RE.search(value) or NUMERIC_ID_RE.fullmatch(value) or len(value) >= 3)


def _regex_entities(text: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for match in UUID_RE.findall(text):
        out.append((match, "uuid"))
    for match in EMAIL_RE.findall(text):
        out.append((match, "email"))
    for match in OPAQUE_ID_RE.findall(text):
        out.append((match, _type_from_prefix(match)))
    for match in NUMERIC_ID_RE.findall(text):
        out.append((match, "numeric_id"))
    return out


def _type_from_prefix(value: str) -> str:
    prefix = value.split("_", 1)[0].split("-", 1)[0].lower()
    return {
        "usr": "user_id",
        "user": "user_id",
        "acct": "account_id",
        "account": "account_id",
        "wallet": "wallet_id",
        "kyc": "kyc_id",
        "sess": "session_id",
        "session": "session_id",
        "order": "order_id",
        "txn": "transaction_id",
        "transaction": "transaction_id",
        "invoice": "invoice_id",
        "tenant": "tenant_id",
        "org": "org_id",
        "affiliate": "affiliate_id",
        "profile": "profile_id",
        "api": "api_key_id",
    }.get(prefix, "opaque_id")


def _normalize_type(entity_type: str, value: str) -> str:
    if EMAIL_RE.fullmatch(value):
        return "email"
    if UUID_RE.fullmatch(value):
        return entity_type if entity_type not in {"object_id", "numeric_id"} else "uuid"
    if value.isdigit() and entity_type in {"object_id", "uuid"}:
        return "numeric_id"
    return entity_type


def _safe_to_force(value: str, entity_type: str, email_force_whitelist: set[str]) -> bool:
    if entity_type == "email":
        return value.lower() in email_force_whitelist
    if entity_type in {"session_id", "api_key_id"}:
        return False
    return True


def _confidence(entity_type: str, key: str | None, path: str, role: str) -> float:
    score = 0.5
    if role in {"attacker", "victim"}:
        score += 0.12
    if key and _type_from_key(key):
        score += 0.18
    if path.startswith("graphql.variables"):
        score += 0.12
    if entity_type in {"wallet_id", "user_id", "account_id", "transaction_id", "invoice_id", "tenant_id", "kyc_id"}:
        score += 0.08
    if "response" in path:
        score += 0.04
    return min(score, 0.98)


def _dedupe(items: Iterable[str]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out
