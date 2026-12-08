"""Rate limiting pe IP (token bucket)."""
import threading
import time


class RateLimiter:
    def __init__(self, rate: float, burst: int):
        self.rate = rate
        self.burst = burst
        self._lock = threading.Lock()
        self._buckets = {}  # ip -> (tokens, ultima_actualizare)

    def allow(self, ip: str) -> bool:
        now = time.monotonic()
        with self._lock:
            tokens, last = self._buckets.get(ip, (self.burst, now))
            tokens = min(self.burst, tokens + (now - last) * self.rate)
            ok = tokens >= 1
            self._buckets[ip] = (tokens - 1 if ok else tokens, now)
            if len(self._buckets) > 10000:  # evita cresterea memoriei
                cutoff = now - 60
                self._buckets = {k: v for k, v in self._buckets.items() if v[1] > cutoff}
            return ok
