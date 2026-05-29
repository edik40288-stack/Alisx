from __future__ import annotations

"""Live target bootstrap capture.

This module is part of the existing capture subsystem.  It exists for the case
where the operator provides only ALISX_TARGET_URL in .env and no
manual browser capture has been saved yet.

Design rules:
- same-origin only;
- paced navigation, not a flooder;
- GET/HEAD discovery by default;
- forms are recorded as evidence, not submitted by default;
- 404/401/403 pages are report evidence only, never executable replay inputs;
- output is normal RequestEnvelope-compatible JSON in data/input, so existing
  NEXUS/proof/runtime stages consume it without a second proof layer.
"""

import html.parser
import json
import os
import random
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any
from urllib.error import URLError
from urllib.parse import urldefrag, urljoin, urlparse

from alisx.core.http_context import get_http_context
from alisx.core.env_policy import env_host_allowed_for_target, env_target_url, lab_max_power_enabled


STATIC_SUFFIXES = (
    ".css", ".js", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
    ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".webm", ".zip", ".gz", ".pdf",
)
STATIC_PATH_PARTS = ("/_next/", "/assets/", "/static/", "/cdn/", "/images/", "/fonts/")
UNSAFE_ROUTE_WORDS = (
    "logout", "delete", "remove", "withdraw", "transfer", "pay", "purchase", "buy",
    "sell", "trade", "confirm", "revoke", "disable", "close-account", "close_account",
)
INTERESTING_ROUTE_WORDS = (
    "login", "register", "profile", "settings", "security", "session", "account",
    "dashboard", "wallet", "transaction", "history", "reset", "password", "avatar",
    "graphql", "api", "export", "upload", "email", "user", "me",
)

TERMINAL_BOOTSTRAP_STATUSES = {401, 403, 404, 405, 410, 422, 429}

# Human-like first clicks for a black-box local lab target.  These are
# same-origin GET discoveries only; they do not submit forms or perform
# destructive actions.  They prevent the crawler from giving up when `/` is a
# 404 but the app lives behind `/docs`, `/login`, `/api`, etc.
COMMON_START_PATHS = (
    "/", "/docs", "/openapi.json", "/redoc",
    "/login", "/register", "/dashboard", "/profile", "/account",
    "/settings", "/security", "/wallet", "/transactions",
    "/api", "/api/health", "/health", "/graphql",
    "/reset", "/password-reset", "/avatar",
)


def _truthy(name: str, default: str = "false") -> bool:
    return os.getenv(name, default).strip().lower() in {"1", "true", "yes", "on"}


def target_url_from_env() -> str:
    return env_target_url()


def _same_origin(base: str, url: str) -> bool:
    b = urlparse(base)
    u = urlparse(url)
    return u.scheme in {"http", "https"} and u.netloc.lower() == b.netloc.lower()


def _origin(url: str) -> str:
    p = urlparse(url)
    if not p.scheme or not p.netloc:
        return ""
    return f"{p.scheme}://{p.netloc}"


def _host(url: str) -> str:
    return (urlparse(url).hostname or "").lower().strip("[]")


def _in_bootstrap_scope(base: str, url: str, allowed_hosts: set[str] | None = None) -> bool:
    if _same_origin(base, url):
        return True
    h = _host(url)
    return bool(h and (h in (allowed_hosts or set()) or env_host_allowed_for_target(h)))


def _clean_url(base: str, href: str) -> str:
    if not href or href.startswith(("mailto:", "tel:", "javascript:", "data:")):
        return ""
    joined = urljoin(base, href)
    joined, _frag = urldefrag(joined)
    return joined


def _is_static_or_noise(url: str) -> bool:
    low = url.lower()
    path = urlparse(low).path
    if path.endswith(STATIC_SUFFIXES):
        return True
    return any(part in low for part in STATIC_PATH_PARTS)


def _is_destructive_route(url: str) -> bool:
    low = url.lower()
    return any(word in low for word in UNSAFE_ROUTE_WORDS)


def _is_terminal_discovery_status(status: int | None) -> bool:
    return int(status) in TERMINAL_BOOTSTRAP_STATUSES if status is not None else False


def _is_executable_bootstrap_status(status: int | None) -> bool:
    if status is None:
        return False
    code = int(status)
    return 200 <= code < 400


def _priority(url: str) -> int:
    low = url.lower()
    score = 10
    for i, word in enumerate(INTERESTING_ROUTE_WORDS):
        if word in low:
            score += 30 - min(i, 20)
    if "?" in url:
        score += 3
    return score


class _HTMLDiscoveryParser(html.parser.HTMLParser):
    def __init__(self, base_url: str):
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.links: list[str] = []
        self.forms: list[dict[str, Any]] = []
        self._current_form: dict[str, Any] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        d = {k.lower(): (v or "") for k, v in attrs}
        if tag.lower() in {"a", "link"} and d.get("href"):
            self.links.append(_clean_url(self.base_url, d.get("href", "")))
        elif tag.lower() in {"script", "img", "iframe"} and d.get("src"):
            self.links.append(_clean_url(self.base_url, d.get("src", "")))
        elif tag.lower() == "form":
            action = _clean_url(self.base_url, d.get("action", "") or self.base_url)
            self._current_form = {
                "action": action,
                "method": (d.get("method") or "GET").upper(),
                "inputs": [],
            }
        elif self._current_form is not None and tag.lower() in {"input", "select", "textarea", "button"}:
            self._current_form["inputs"].append({
                "tag": tag.lower(),
                "name": d.get("name", ""),
                "type": d.get("type", tag.lower()),
                "placeholder": d.get("placeholder", ""),
                "value_present": bool(d.get("value")),
            })

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "form" and self._current_form is not None:
            self.forms.append(self._current_form)
            self._current_form = None



def _openapi_envelopes(base: str, spec: Any) -> list[dict[str, Any]]:
    """Convert OpenAPI paths into normal request envelopes without guessing GET.

    Stateful operations are recorded with their declared method, but are not
    given fake bodies. Existing executors will treat missing bodies as not ready
    instead of sending wrong GET/POST noise. This fixes 405 storms while keeping
    manual-login/session capture design intact.
    """
    if not isinstance(spec, dict):
        return []
    paths = spec.get("paths")
    if not isinstance(paths, dict):
        return []
    out: list[dict[str, Any]] = []
    methods = {"get", "post", "put", "patch", "delete", "head", "options"}
    for path, ops in paths.items():
        if not isinstance(path, str) or not isinstance(ops, dict):
            continue
        url = urljoin(base.rstrip("/") + "/", path.lstrip("/"))
        if not _same_origin(base, url) or _is_static_or_noise(url) or (_is_destructive_route(url) and not lab_max_power_enabled()):
            continue
        for m, op in ops.items():
            method = str(m).lower()
            if method not in methods:
                continue
            body = None
            headers = {"Accept": "application/json,text/plain,*/*"}
            if method in {"post", "put", "patch"}:
                headers["Content-Type"] = "application/json"
            out.append({
                "capture_role": "attacker",
                "request": {"url": url, "method": method.upper(), "headers": headers, "body": body},
                "url": url,
                "method": method.upper(),
                "headers": headers,
                "body": body,
                "source": "openapi_method_inventory",
                "operation_id": (op or {}).get("operationId") if isinstance(op, dict) else None,
                "requires_manual_session": True,
                "requires_body_capture": method in {"post", "put", "patch"},
                "do_not_guess_method": True,
                "planning_only": method in {"post", "put", "patch"},
                "bootstrap_context_only": True,
            })
    return out


def _try_parse_json(text: str) -> Any:
    try:
        return json.loads(text)
    except Exception:
        return None

@dataclass
class BootstrapVisit:
    url: str
    method: str
    status: int | None
    content_type: str
    bytes_read: int
    links_found: int
    forms_found: int
    verdict: str
    reason: str
    elapsed_ms: int
    source_file: str = ""
    forms: list[dict[str, Any]] = field(default_factory=list)


def _fetch(url: str, timeout: float, *, method: str = "GET", follow_redirects: bool | None = None) -> tuple[int | None, dict[str, str], str, bytes, str]:
    headers = {
        "User-Agent": os.getenv("ALISX_BOOTSTRAP_USER_AGENT", "ALISX-LabBrowser/1.0 authorized-local-capture"),
        "Accept": "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.2",
        "Accept-Language": os.getenv("ALISX_BOOTSTRAP_ACCEPT_LANGUAGE", "en-US,en;q=0.8"),
    }
    try:
        ctx = get_http_context()
        # Bootstrap is discovery/capture intake only. It must not rewrite methods
        # or become an executor; the real brain/planner decides later.
        if follow_redirects is None:
            follow_redirects = os.getenv("ALISX_FOLLOW_TARGET_REDIRECTS", "true").strip().lower() not in {"0", "false", "no", "off"}
        resp = ctx.request(method.upper(), url, headers=headers, timeout=timeout, follow_redirects=bool(follow_redirects), reason="target_bootstrap")
        body = resp.content[: int(os.getenv("ALISX_BOOTSTRAP_MAX_BODY_BYTES", "50000000" if lab_max_power_enabled() else "600000"))]
        return int(resp.status_code), dict(resp.headers), str(resp.url), body, "OK"
    except Exception as exc:
        name = type(exc).__name__
        return None, {}, url, b"", f"ERROR:{name}:{str(exc)[:200]}"
    except Exception as exc:
        return None, {}, url, b"", f"ERROR:{type(exc).__name__}:{str(exc)[:200]}"


def run_target_bootstrap_capture(
    input_dir: str | Path = "data/input",
    reports_dir: str | Path = "data/reports",
    *,
    target_url: str | None = None,
    max_pages: int | None = None,
) -> list[BootstrapVisit]:
    """Capture same-origin pages from ALISX_TARGET_URL into existing input format."""
    base = (target_url or target_url_from_env()).strip()
    input_path = Path(input_dir); input_path.mkdir(parents=True, exist_ok=True)
    reports_path = Path(reports_dir); reports_path.mkdir(parents=True, exist_ok=True)
    if not base:
        return []
    if not base.startswith(("http://", "https://")):
        base = "http://" + base

    # MAX_POWER means deeper valid evidence, not blind route spray.  The old
    # 100000-page default caused late-stage request bursts and then replayed
    # 404/401 pages as if they were useful captures.  Keep discovery bounded
    # unless the operator explicitly opts into a larger crawl.
    max_pages = max_pages or int(os.getenv("ALISX_BOOTSTRAP_MAX_PAGES", "90" if lab_max_power_enabled() else "40"))
    timeout = float(os.getenv("ALISX_BOOTSTRAP_TIMEOUT_SEC", "12" if lab_max_power_enabled() else "8"))
    min_delay = float(os.getenv("ALISX_BOOTSTRAP_MIN_DELAY_SEC", "0.35" if lab_max_power_enabled() else "0.25"))
    max_delay = float(os.getenv("ALISX_BOOTSTRAP_MAX_DELAY_SEC", "1.35" if lab_max_power_enabled() else "1.15"))

    canonical_base = base
    allowed_redirect_hosts: set[str] = set()
    queue: list[str] = []
    for path in COMMON_START_PATHS:
        queue.append(urljoin(canonical_base.rstrip("/") + "/", path.lstrip("/")))
    queue = list(dict.fromkeys(queue))
    seen: set[str] = set()
    visits: list[BootstrapVisit] = []

    while queue and len(visits) < max_pages:
        url = queue.pop(0)
        if not url or url in seen:
            continue
        seen.add(url)
        if not _in_bootstrap_scope(canonical_base, url, allowed_redirect_hosts):
            continue
        if _is_static_or_noise(url):
            continue
        if _is_destructive_route(url) and not lab_max_power_enabled():
            visits.append(BootstrapVisit(url, "GET", None, "", 0, 0, 0, "SKIPPED", "destructive-looking route skipped", 0))
            continue

        time.sleep(random.uniform(min_delay, max_delay))
        started = time.time()
        status, headers, final_url, body, fetch_state = _fetch(url, timeout, follow_redirects=True)
        if final_url and _host(final_url) and not _same_origin(canonical_base, final_url):
            # Accept only the concrete host reached from the operator-supplied
            # target URL / already accepted target host. This handles legitimate
            # app moves without opening arbitrary cross-site crawling.
            allowed_redirect_hosts.add(_host(final_url))
            new_origin = _origin(final_url)
            if new_origin:
                canonical_base = new_origin
                (reports_path / "TARGET_REDIRECT_SCOPE.json").write_text(json.dumps({
                    "source_env_target_url": base,
                    "canonical_base_url": canonical_base,
                    "final_url": final_url,
                    "allowed_redirect_hosts": sorted(allowed_redirect_hosts),
                    "policy": "ALISX_TARGET_URL is root; only observed redirect hosts from that root are added."
                }, indent=2, ensure_ascii=False), encoding="utf-8")
        elapsed_ms = int((time.time() - started) * 1000)
        content_type = str(headers.get("Content-Type") or headers.get("content-type") or "")
        text = body.decode("utf-8", errors="ignore") if body else ""
        executable_status = _is_executable_bootstrap_status(status)
        terminal_status = _is_terminal_discovery_status(status)
        parser = _HTMLDiscoveryParser(final_url or url)
        # Do not expand links from terminal error pages.  Many SPAs return an
        # app shell or generic links on 404; following those near the end of a
        # run created the observed late request burst and browser blank page.
        if executable_status and ("html" in content_type.lower() or "<html" in text[:1000].lower() or "<a " in text.lower()):
            try:
                parser.feed(text)
            except Exception:
                pass

        discovered: list[str] = []
        if executable_status:
            for href in parser.links:
                clean = _clean_url(final_url or url, href)
                if not clean or clean in seen or not _in_bootstrap_scope(canonical_base, clean, allowed_redirect_hosts):
                    continue
                if _is_static_or_noise(clean) or (_is_destructive_route(clean) and not lab_max_power_enabled()):
                    continue
                discovered.append(clean)
        discovered = sorted(set(discovered), key=lambda u: (-_priority(u), len(u)))
        links_per_page = int(os.getenv("ALISX_BOOTSTRAP_LINKS_PER_PAGE", "16" if lab_max_power_enabled() else "12"))
        for nxt in discovered[: links_per_page]:
            if nxt not in queue and len(queue) < max_pages * 2:
                queue.append(nxt)

        idx = len(visits) + 1
        record = {
            "capture_role": "attacker",
            "request": {"url": final_url or url, "method": "GET", "headers": {"Accept": "text/html,application/json,*/*"}},
            "response": {"status": status, "headers": headers, "body": text[: int(os.getenv("ALISX_BOOTSTRAP_STORE_BODY_CHARS", "50000000" if lab_max_power_enabled() else "120000"))]},
            "url": final_url or url,
            "method": "GET",
            "status": status,
            "response_body": text[: int(os.getenv("ALISX_BOOTSTRAP_STORE_BODY_CHARS", "50000000" if lab_max_power_enabled() else "120000"))],
            "captured_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "source": "target_bootstrap_capture",
            "forms_observed": parser.forms if executable_status else [],
            "links_observed_count": len(discovered),
            "executable_capture": executable_status,
            "terminal_discovery_status": terminal_status,
        }
        source_file = ""
        if executable_status:
            source_path = input_path / f"bootstrap_{idx:03d}.json"
            source_path.write_text(json.dumps(record, indent=2, ensure_ascii=False), encoding="utf-8")
            source_file = str(source_path)

        # If this response is an OpenAPI document, use it as the authority for
        # HTTP methods. Do not blindly GET every discovered endpoint; that is
        # what created 405 noise. These method envelopes feed the existing
        # pipeline and remain non-submitting unless a real body/session was
        # captured from the operator's browser.
        parsed_spec = _try_parse_json(text) if executable_status and ("json" in content_type.lower() or "openapi" in text[:2000].lower()) else None
        method_envelopes = _openapi_envelopes(canonical_base, parsed_spec)
        max_openapi = int(os.getenv("ALISX_BOOTSTRAP_MAX_OPENAPI_ENVELOPES", "500" if lab_max_power_enabled() else "200"))
        for j, env in enumerate(method_envelopes[: max_openapi], start=1):
            env_file = input_path / f"openapi_{idx:03d}_{j:03d}_{env['method'].lower()}.json"
            env_file.write_text(json.dumps(env, indent=2, ensure_ascii=False), encoding="utf-8")

        visits.append(BootstrapVisit(
            url=final_url or url,
            method="GET",
            status=status,
            content_type=content_type,
            bytes_read=len(body or b""),
            links_found=len(discovered),
            forms_found=len(parser.forms),
            verdict="DONE" if status is not None else "ERROR",
            reason=fetch_state,
            elapsed_ms=elapsed_ms,
            source_file=str(source_file),
            forms=(parser.forms[:10] if executable_status else []),
        ))

    (reports_path / "TARGET_BOOTSTRAP_CAPTURE.json").write_text(json.dumps([asdict(v) for v in visits], indent=2, ensure_ascii=False), encoding="utf-8")
    counts: dict[str, int] = {}
    for v in visits:
        counts[v.verdict] = counts.get(v.verdict, 0) + 1
    lines = [
        "# Target Bootstrap Capture",
        "",
        "Existing capture subsystem fallback: when only `ALISX_TARGET_URL` is supplied, it creates normal request envelopes for the rest of ALISX.",
        "",
        f"- target: `{base}`",
        f"- canonical_base: `{canonical_base}`",
        f"- allowed_redirect_hosts: `{', '.join(sorted(allowed_redirect_hosts)) or '-'}`",
        f"- visits: `{len(visits)}`",
        f"- counts: `{counts}`",
        "",
        "## Visits",
    ]
    for v in visits[:120]:
        marker = " executable" if v.source_file else " evidence-only"
        lines.append(f"- **{v.verdict}** `{v.status}` `{v.url}`{marker} links={v.links_found} forms={v.forms_found} — {v.reason}")
    (reports_path / "TARGET_BOOTSTRAP_CAPTURE.md").write_text("\n".join(lines), encoding="utf-8")
    return visits
