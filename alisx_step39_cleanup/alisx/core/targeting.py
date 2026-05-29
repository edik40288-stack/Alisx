from __future__ import annotations

from urllib.parse import urlparse, urlunparse


def _csv(value: str) -> list[str]:
    return [x.strip() for x in value.split(',') if x.strip()]


from alisx.core.runtime_matrix import target_url as _matrix_target_url, target_domains as _matrix_target_domains

def target_url() -> str:
    return _matrix_target_url().strip()


def target_domains() -> list[str]:
    domains = list(_matrix_target_domains())
    tu = target_url()
    if tu:
        try:
            host = urlparse(tu if '://' in tu else 'https://' + tu).netloc
            if host and host not in domains:
                domains.insert(0, host)
        except Exception:
            pass
    return domains


def primary_domain(default: str = '') -> str:
    domains = target_domains()
    return domains[0] if domains else default


def primary_base_url(default: str = '') -> str:
    tu = target_url()
    if tu:
        parsed = urlparse(tu if '://' in tu else 'https://' + tu)
        if parsed.netloc:
            return urlunparse((parsed.scheme or 'https', parsed.netloc, '', '', '', '')).rstrip('/')
    d = primary_domain()
    return d.rstrip('/') if d.startswith(('http://','https://')) else 'https://' + d.strip('/')


def is_target_url(url: str) -> bool:
    if not url:
        return False
    try:
        host = urlparse(url if '://' in url else 'https://' + url).netloc.lower()
    except Exception:
        return False
    for domain in target_domains():
        d = domain.lower()
        if d.startswith(('http://','https://')):
            d = urlparse(d).netloc.lower()
        d = d.strip('/')
        if host == d or host.endswith('.' + d):
            return True
    return False


def target_route_url(route: str, base: str | None = None) -> str:
    if route.startswith(('http://','https://')):
        return route
    b = (base or primary_base_url()).rstrip('/')
    if not route.startswith('/'):
        route = '/' + route
    return b + route
