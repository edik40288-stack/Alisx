from __future__ import annotations

import re
from typing import Any
from .surface_asset import SurfaceAsset, make_asset, normalize_host

BUCKET_RE = re.compile(r"(?:https?://)?([a-z0-9][a-z0-9.-]{2,80}\.(?:s3\.amazonaws\.com|storage\.googleapis\.com|blob\.core\.windows\.net))", re.I)


def map_cloud_buckets(reports: dict[str, Any]) -> list[SurfaceAsset]:
    out: list[SurfaceAsset] = []
    text = _stringify(reports)[:1000000]
    for host in BUCKET_RE.findall(text):
        h = normalize_host(host)
        cloud = "AWS S3" if "s3.amazonaws.com" in h else "Google Cloud Storage" if "storage.googleapis.com" in h else "Azure Blob"
        out.append(make_asset(host=h, endpoint="/", service="object_storage", technology=cloud, auth_required="unknown", confidence=0.74, source="cloud_bucket_mapper", kind="cloud_bucket", cloud=cloud, tags=["cloud_bucket", "object_storage"], evidence={"host": h}))
    return out


def _stringify(obj: Any) -> str:
    try:
        import json
        return json.dumps(obj, ensure_ascii=False, default=str)
    except Exception:
        return str(obj)
