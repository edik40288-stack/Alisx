from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin, urlparse

from .config import MapperConfig

PATH_RE = re.compile(r"(?P<quote>['\"`])(?P<path>/(?:api|graphql|v\d|admin|user|account|settings|internal|ajax|rest|rpc|oauth|auth|billing|invoice)[A-Za-z0-9_./{}?&=%:\-]*)\1", re.I)
GENERIC_PATH_RE = re.compile(r"(?P<quote>['\"`])(?P<path>/[A-Za-z0-9_./{}?&=%:\-]{3,})\1")
STATIC_EXT_RE = re.compile(r"\.(png|jpe?g|gif|svg|webp|ico|woff2?|ttf|otf|eot|css|map|mp4|mp3|avi|mov|pdf|zip|gz)(\?|$)", re.I)
DANGEROUS_TEXT_RE = re.compile(r"delete|remove|destroy|cancel|pay|buy|order|submit|save|update|logout|sign\\s*out|transfer|withdraw|refund", re.I)


@dataclass(slots=True)
class FormInfo:
    action: str
    method: str
    enctype: str | None
    fields: list[dict[str, Any]] = field(default_factory=list)


@dataclass(slots=True)
class PageSurface:
    links: list[str] = field(default_factory=list)
    forms: list[FormInfo] = field(default_factory=list)
    safe_selectors: list[str] = field(default_factory=list)
    js_paths: list[str] = field(default_factory=list)


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = {ch: text.count(ch) for ch in set(text)}
    return -sum((count / len(text)) * math.log2(count / len(text)) for count in counts.values())


def is_static_url(url: str, config: MapperConfig, content_type: str | None = None) -> bool:
    lower = url.lower()
    if content_type:
        ct = content_type.lower().split(";")[0].strip()
        if ct in {"image/png", "image/jpeg", "image/gif", "image/svg+xml", "font/woff2", "font/woff", "text/css"}:
            return True
    return any(lower.endswith(ext) or f"{ext}?" in lower for ext in config.static_extensions)


def is_dynamic_controller_static(url: str) -> bool:
    parsed = urlparse(url)
    return any(token in parsed.path.lower() for token in ("/api/", "/graphql", "/download", "/file", "/asset/secure"))


def should_keep_resource(url: str, config: MapperConfig, content_type: str | None = None) -> bool:
    if not is_static_url(url, config, content_type):
        return True
    return is_dynamic_controller_static(url)


def extract_paths_from_js(source: str, base_url: str) -> list[str]:
    candidates: set[str] = set()
    for regex in (PATH_RE, GENERIC_PATH_RE):
        for match in regex.finditer(source):
            path = match.group("path")
            if len(path) > 500 or STATIC_EXT_RE.search(path):
                continue
            if path.count("/") == 1 and shannon_entropy(path.strip("/")) < 2.3:
                continue
            candidates.add(urljoin(base_url, path))
    return sorted(candidates)


async def extract_page_surface(page: Any, config: MapperConfig) -> PageSurface:
    data = await page.evaluate(
        """
        () => {
          const abs = (u) => { try { return new URL(u, location.href).href } catch { return null } };
          const links = [...document.querySelectorAll('a[href], area[href]')].map(a => abs(a.getAttribute('href'))).filter(Boolean);
          const forms = [...document.querySelectorAll('form')].map((f, idx) => ({
            action: abs(f.getAttribute('action') || location.href),
            method: (f.getAttribute('method') || 'GET').toUpperCase(),
            enctype: f.getAttribute('enctype') || null,
            fields: [...f.querySelectorAll('input,select,textarea,button')].map(el => ({
              name: el.getAttribute('name') || el.getAttribute('id') || '',
              type: el.getAttribute('type') || el.tagName.toLowerCase(),
              required: !!el.required
            }))
          }));
          const clickable = [...document.querySelectorAll('button,[role=button],[role=tab],[data-toggle],[data-bs-toggle],summary,[aria-expanded]')]
            .slice(0, 250)
            .map((el, idx) => {
              if (!el.dataset.alisxSelectorId) el.dataset.alisxSelectorId = 'alisx-' + idx + '-' + Math.random().toString(36).slice(2);
              return {
                text: (el.innerText || el.getAttribute('aria-label') || el.getAttribute('title') || '').trim().slice(0, 120),
                selector: `[data-alisx-selector-id="${el.dataset.alisxSelectorId}"]`,
                disabled: !!el.disabled,
                type: el.getAttribute('type') || ''
              };
            });
          const safeSelectors = clickable
            .filter(x => !x.disabled && x.type.toLowerCase() !== 'submit')
            .filter(x => !/(delete|remove|destroy|cancel|pay|buy|order|submit|save|update|logout|sign\\s*out|transfer|withdraw|refund)/i.test(x.text))
            .map(x => x.selector);
          return {links, forms, safeSelectors};
        }
        """
    )
    return PageSurface(
        links=list(dict.fromkeys([u for u in data.get("links", []) if u])),
        forms=[FormInfo(**f) for f in data.get("forms", []) if f.get("action")],
        safe_selectors=data.get("safeSelectors", [])[: config.max_clicks_per_page],
    )


def selector_is_safe_label(text: str) -> bool:
    return not bool(DANGEROUS_TEXT_RE.search(text or ""))
