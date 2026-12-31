"""Bounded LRU token-bucket rate limiter and strict DNS-rebinding Origin validator."""

from __future__ import annotations

import threading
import time
from collections import OrderedDict
from urllib.parse import urlparse


class TokenBucketRateLimiter:
    """Thread-safe bounded LRU per-key token bucket rate limiter (zero unbounded memory growth)."""

    def __init__(self, requests_per_minute: int, *, max_entries: int = 10_000) -> None:
        self.capacity = float(max(1, requests_per_minute))
        self.refill_rate_per_sec = self.capacity / 60.0
        self.max_entries = max(10, max_entries)
        self._idle_ttl_sec = (self.capacity / self.refill_rate_per_sec) + 60.0
        self._buckets: OrderedDict[str, tuple[float, float]] = OrderedDict()
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        with self._lock:
            self._evict_stale_locked(now)
            if key in self._buckets:
                tokens, last_ts = self._buckets.pop(key)
                elapsed = max(0.0, now - last_ts)
                tokens = min(self.capacity, tokens + elapsed * self.refill_rate_per_sec)
            else:
                tokens = self.capacity

            if tokens >= 1.0:
                self._buckets[key] = (tokens - 1.0, now)
                allowed = True
            else:
                self._buckets[key] = (tokens, now)
                allowed = False

            while len(self._buckets) > self.max_entries:
                self._buckets.popitem(last=False)
            return allowed

    def _evict_stale_locked(self, now: float) -> None:
        # Opportunistically evict oldest idle buckets from the head of the OrderedDict
        evicted = 0
        while self._buckets and evicted < 16:
            oldest_key, (_, last_ts) = next(iter(self._buckets.items()))
            if (now - last_ts) > self._idle_ttl_sec:
                self._buckets.pop(oldest_key)
                evicted += 1
            else:
                break


class OriginValidator:
    """
    Strictly validates HTTP Origin headers (RFC 6454) against an allowlist to block
    DNS rebinding attacks. Rejects userinfo (`@`), paths, queries, fragments, and
    unauthorized ports unless an entry explicitly uses a `:*` port wildcard.
    """

    def __init__(self, allowed_origins: list[str]) -> None:
        self._exact: set[str] = set()
        self._any_port: set[str] = set()
        for entry in allowed_origins:
            cleaned = entry.strip().rstrip("/").lower()
            if not cleaned:
                continue
            if cleaned.endswith(":*"):
                self._any_port.add(cleaned[:-2])
            else:
                self._exact.add(cleaned)

    def is_allowed(self, origin: str | None) -> bool:
        # Non-browser clients (CLI, server-to-server) may omit Origin header
        if origin is None:
            return True
        raw = origin.strip()
        if not raw or raw.lower() == "null":
            return False

        parsed = urlparse(raw)
        # RFC 6454 Origin MUST be strictly `scheme://host[:port]` with no userinfo/path/query/fragment
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            return False
        if parsed.username is not None or parsed.password is not None or "@" in raw:
            return False
        if parsed.path not in ("", "/") or parsed.params or parsed.query or parsed.fragment:
            return False

        try:
            port = parsed.port
        except ValueError:
            return False

        scheme = parsed.scheme.lower()
        host = parsed.hostname.lower()
        exact_norm = f"{scheme}://{host}:{port}" if port is not None else f"{scheme}://{host}"
        base_norm = f"{scheme}://{host}"

        if exact_norm in self._exact:
            return True
        return base_norm in self._any_port
