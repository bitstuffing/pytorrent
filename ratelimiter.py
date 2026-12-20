"""Thread-safe token-bucket rate limiting."""

import threading
from time import monotonic


class RateLimiter:
    """Token bucket measured in bytes per second.  A rate of 0 is unlimited."""

    def __init__(self, rate_bytes_per_sec=0):
        self._condition = threading.Condition(threading.Lock())
        self._rate = 0.0
        self._capacity = 1.0
        self._tokens = 0.0
        self._last = monotonic()
        self._waiters = 0
        self.configure(rate_bytes_per_sec)

    @property
    def rate(self):
        with self._condition:
            return self._rate

    @property
    def rate_bytes_per_sec(self):
        return self.rate

    def configure(self, rate_bytes_per_sec):
        try:
            rate = float(rate_bytes_per_sec)
        except (TypeError, ValueError):
            rate = 0.0
        if rate < 0:
            rate = 0.0
        with self._condition:
            self._rate = rate
            self._capacity = max(rate, 1.0)
            self._tokens = min(self._tokens, self._capacity)
            if rate == 0.0:
                self._tokens = 0.0
            self._last = monotonic()
            self._condition.notify_all()
        return self

    def acquire(self, num_bytes, timeout=None):
        """Consume ``num_bytes`` tokens, waiting as needed.

        Returns the number of seconds spent waiting.  Raises ``TimeoutError``
        when ``timeout`` expires before the request can be served.
        """
        try:
            amount = float(num_bytes)
        except (TypeError, ValueError):
            return 0.0
        if amount <= 0:
            return 0.0

        started = monotonic()
        deadline = None if timeout is None else started + max(0.0, float(timeout))
        waiting = False
        with self._condition:
            if self._rate > 0.0:
                self._waiters += 1
                waiting = True
            try:
                while True:
                    now = monotonic()
                    if self._rate <= 0.0:
                        return 0.0
                    elapsed = max(0.0, now - self._last)
                    self._tokens += elapsed * self._rate
                    self._last = now
                    if self._waiters <= 0:
                        self._tokens = min(self._tokens, self._capacity)
                    if self._tokens >= amount:
                        self._tokens = max(0.0, self._tokens - amount)
                        return now - started
                    delay = (amount - self._tokens) / self._rate
                    if deadline is not None:
                        remaining = deadline - now
                        if remaining <= 0:
                            raise TimeoutError(
                                "rate limit wait timed out"
                            )
                        delay = min(delay, remaining)
                    self._condition.wait(delay)
            finally:
                if waiting:
                    self._waiters = max(0, self._waiters - 1)


class CompositeRateLimiter:
    """Acquire through several limiters, for example global and per torrent."""

    def __init__(self, limiters=None):
        self.limiters = list(limiters or [])

    def add(self, limiter):
        if limiter is not None and limiter not in self.limiters:
            self.limiters.append(limiter)
        return self

    def configure(self, rate_bytes_per_sec):
        for limiter in self.limiters:
            limiter.configure(rate_bytes_per_sec)
        return self

    def acquire(self, num_bytes, timeout=None):
        total = 0.0
        remaining = None if timeout is None else max(0.0, float(timeout))
        for limiter in self.limiters:
            started = monotonic()
            waited = limiter.acquire(num_bytes, timeout=remaining)
            total += max(0.0, waited)
            if remaining is not None:
                remaining -= monotonic() - started
                if remaining < 0:
                    remaining = 0.0
        return total
