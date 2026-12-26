"""Stops a single user or address from flooding the API."""

import math
import threading
import time
from collections import Counter


class RateLimit:
    """At most `limit` requests per period. All counters start again together, so the memory cannot fill up."""

    def __init__(self, limit, seconds=60, clock=time.monotonic):
        self.limit, self.seconds, self.clock = limit, seconds, clock
        self.start, self.counts, self.lock = clock(), Counter(), threading.Lock()

    def wait(self, who):
        """0 if the request may go on, otherwise the seconds until the next try."""
        with self.lock:
            now = self.clock()
            if now - self.start >= self.seconds:
                self.start, self.counts = now, Counter()
            self.counts[who] += 1
            if self.counts[who] <= self.limit:
                return 0
            return math.ceil(self.start + self.seconds - now)
