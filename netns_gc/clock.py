"""Clock abstractions used by deterministic recovery timelines."""

from __future__ import annotations

import time


class Clock:
    """Monotonic wall clock used by production-style runs."""

    def now(self) -> float:
        return time.monotonic()


class FakeClock:
    """Deterministic clock advanced explicitly by tests and acceptance."""

    def __init__(self, start: float = 1_700_000_000.0):
        self._now = float(start)

    def now(self) -> float:
        return self._now

    def advance(self, seconds: float) -> float:
        self._now += float(seconds)
        return self._now
