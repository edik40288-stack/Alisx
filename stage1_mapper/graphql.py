from __future__ import annotations

from typing import Any

INTROSPECTION_QUERY = """
query IntrospectionQuery {
  __schema {
    queryType { name fields { name args { name type { kind name ofType { kind name ofType { kind name } } } } } }
    mutationType { name fields { name args { name type { kind name ofType { kind name ofType { kind name } } } } } }
    subscriptionType { name fields { name args { name type { kind name ofType { kind name ofType { kind name } } } } } }
    types { kind name fields { name } inputFields { name } enumValues { name } }
  }
}
""".strip()


def _type_name(type_obj: dict[str, Any] | None) -> str:
    if not type_obj:
        return "Unknown"
    if type_obj.get("name"):
        return str(type_obj["name"])
    of_type = type_obj.get("ofType")
    inner = _type_name(of_type if isinstance(of_type, dict) else None)
    kind = str(type_obj.get("kind") or "")
    if kind == "LIST":
        return f"Array[{inner}]"
    if kind == "NON_NULL":
        return inner
    return inner


def operations_from_schema(schema: dict[str, Any]) -> list[dict[str, Any]]:
    root = schema.get("data", {}).get("__schema") or schema.get("__schema") or {}
    out: list[dict[str, Any]] = []
    for op_kind, root_key in (("query", "queryType"), ("mutation", "mutationType"), ("subscription", "subscriptionType")):
        root_type = root.get(root_key) or {}
        for field in root_type.get("fields") or []:
            args = []
            for arg in field.get("args") or []:
                args.append({"name": arg.get("name"), "type": _type_name(arg.get("type"))})
            out.append({"operation_kind": op_kind, "name": field.get("name"), "args": args})
    return [x for x in out if x.get("name")]


def looks_like_graphql(url: str, content_type: str | None = None, body: str | None = None) -> bool:
    if "graphql" in url.lower():
        return True
    if body and ("query" in body and ("mutation" in body or "__schema" in body or "operationName" in body)):
        return True
    if content_type and "graphql" in content_type.lower():
        return True
    return False
