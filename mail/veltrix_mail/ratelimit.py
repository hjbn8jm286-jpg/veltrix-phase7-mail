"""In-process connection and concurrency limits for public SMTP/IMAP listeners."""
from __future__ import annotations

import threading
import time
from collections import defaultdict


class ConnectionLimiter:
    """Track concurrent connections and accepted connections per source IP."""

    def __init__(
        self,
        *,
        max_concurrent_per_ip: int = 20,
        max_accepts_per_min_per_ip: int = 60,
    ):
        self.max_concurrent_per_ip = int(max_concurrent_per_ip)
        self.max_accepts_per_min_per_ip = int(max_accepts_per_min_per_ip)
        self._lock = threading.Lock()
        self._concurrent: dict[str, int] = defaultdict(int)
        self._window: dict[str, tuple[float, int]] = {}
        self._last_acquire: dict[str, float] = {}

    def _expire_stale_locked(self, now: float) -> None:
        stale = [ip for ip, ts in self._last_acquire.items() if now - ts > 600.0]
        for ip in stale:
            self._concurrent.pop(ip, None)
            self._last_acquire.pop(ip, None)

    def acquire(self, peer_ip: str) -> bool:
        ip = str(peer_ip or "unknown")
        now = time.time()
        with self._lock:
            self._expire_stale_locked(now)
            start, count = self._window.get(ip, (now, 0))
            if now - start >= 60.0:
                start, count = now, 0
            if count >= self.max_accepts_per_min_per_ip:
                self._window[ip] = (start, count)
                return False
            if self._concurrent[ip] >= self.max_concurrent_per_ip:
                return False
            self._window[ip] = (start, count + 1)
            self._concurrent[ip] += 1
            self._last_acquire[ip] = now
            return True

    def release(self, peer_ip: str) -> None:
        ip = str(peer_ip or "unknown")
        with self._lock:
            cur = self._concurrent.get(ip, 0)
            if cur <= 1:
                self._concurrent.pop(ip, None)
            else:
                self._concurrent[ip] = cur - 1
