from __future__ import annotations

import time
import email.utils
import urllib.error
import urllib.request
import socket
import ssl
from email.message import Message
from typing import Dict

from .config import Stage2Config
from .models import RequestSpec, ResponseRecord
from .util import sha256_bytes


class RateLimiter:
    def __init__(self, rps: float):
        self.delay = 1.0 / max(rps, 0.0001)
        self.last = 0.0

    def wait(self) -> None:
        now = time.time()
        elapsed = now - self.last
        if elapsed < self.delay:
            time.sleep(self.delay - elapsed)
        self.last = time.time()

    def slow_down_for(self, seconds: float) -> None:
        self.delay = max(self.delay, float(seconds))


def _headers_to_dict(headers: Message | Dict[str, str] | None) -> dict[str, str]:
    if not headers:
        return {}
    try:
        return {str(k): str(v) for k, v in dict(headers).items()}
    except Exception:
        return {}


def _retry_after_seconds(value: str | None, default: int) -> int:
    if not value:
        return default
    raw = value.strip()
    try:
        return max(1, int(raw))
    except Exception:
        pass
    try:
        dt = email.utils.parsedate_to_datetime(raw)
        return max(1, int(dt.timestamp() - time.time()))
    except Exception:
        return default


def _safe_read_body(stream, limit: int) -> tuple[bytes, str | None]:
    try:
        return stream.read(limit), None
    except Exception as exc:
        return b"", f"body_read_error:{type(exc).__name__}: {exc}"


class ReplayEngine:
    def __init__(self, config: Stage2Config):
        self.config = config
        self.limiter = RateLimiter(config.rate_limit_rps)
        self.requests_sent = 0
        self.rate_limit_events: list[dict] = []

    def _record_rate_limit(self, headers: dict[str, str]) -> None:
        wait = _retry_after_seconds(headers.get("Retry-After") or headers.get("retry-after"), self.config.retry_after_default_seconds)
        self.rate_limit_events.append({"retry_after_seconds": wait, "headers": {k: v for k, v in headers.items() if k.lower() in {"retry-after", "x-ratelimit-reset", "x-rate-limit-reset"}}})
        if self.config.auto_adapt_rate:
            self.limiter.slow_down_for(wait)

    def _record_sent(self) -> None:
        self.requests_sent += 1

    def send(self, spec: RequestSpec) -> ResponseRecord:
        if not self.config.enable_network or self.config.mode == "plan_only":
            return ResponseRecord(status=0, headers={}, body_sample="", body_sha256="", elapsed_seconds=0.0, error="network_disabled")
        if self.requests_sent >= self.config.max_total_requests:
            return ResponseRecord(status=0, headers={}, body_sample="", body_sha256="", elapsed_seconds=0.0, error="max_total_requests_reached")
        if "requires_fresh_csrf" in spec.notes:
            return ResponseRecord(status=0, headers={}, body_sample="", body_sha256="", elapsed_seconds=0.0, error="requires_fresh_csrf", content_type="")
        self.limiter.wait()
        data = spec.body if spec.method.upper() in set(self.config.send_body_with_methods) else None
        req = urllib.request.Request(spec.url, data=data, method=spec.method, headers={k: v for k, v in spec.headers.items() if v is not None})
        start = time.perf_counter()
        try:
            with urllib.request.urlopen(req, timeout=self.config.timeout_seconds) as resp:
                body, read_err = _safe_read_body(resp, self.config.max_response_bytes)
                elapsed = time.perf_counter() - start
                self._record_sent()
                headers = _headers_to_dict(resp.headers)
                status = int(getattr(resp, "status", 0) or 0)
                if status == 429:
                    self._record_rate_limit(headers)
                return ResponseRecord(
                    status=status,
                    headers=headers,
                    body_sample=body.decode("utf-8", errors="replace")[:4096] if self.config.store_response_bodies else "",
                    body_sha256=sha256_bytes(body),
                    elapsed_seconds=elapsed,
                    content_type=resp.headers.get("content-type", "") if resp.headers else "",
                    error=read_err,
                    rate_limited=status == 429,
                )
        except urllib.error.HTTPError as exc:
            body, read_err = _safe_read_body(exc, self.config.max_response_bytes)
            elapsed = time.perf_counter() - start
            self._record_sent()
            headers = _headers_to_dict(exc.headers)
            status = int(getattr(exc, "code", 0) or 0)
            if status == 429:
                self._record_rate_limit(headers)
            return ResponseRecord(
                status=status,
                headers=headers,
                body_sample=body.decode("utf-8", errors="replace")[:4096] if self.config.store_response_bodies else "",
                body_sha256=sha256_bytes(body),
                elapsed_seconds=elapsed,
                content_type=exc.headers.get("content-type", "") if exc.headers else "",
                error=read_err,
                rate_limited=status == 429,
            )
        except (urllib.error.URLError, TimeoutError, socket.timeout, ConnectionResetError, ConnectionAbortedError, ssl.SSLError, OSError) as exc:
            elapsed = time.perf_counter() - start
            self._record_sent()
            return ResponseRecord(status=0, headers={}, body_sample="", body_sha256="", elapsed_seconds=elapsed, error=type(exc).__name__ + ": " + str(exc))
        except Exception as exc:
            elapsed = time.perf_counter() - start
            self._record_sent()
            return ResponseRecord(status=0, headers={}, body_sample="", body_sha256="", elapsed_seconds=elapsed, error=type(exc).__name__ + ": " + str(exc))
