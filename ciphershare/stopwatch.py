"""Timing for the measurements shown in the labs."""
from datetime import datetime, timezone
from time import perf_counter_ns


class Stopwatch:
    """Starts when created; reports elapsed milliseconds."""

    def __init__(self):
        self._start = perf_counter_ns()

    def elapsed_ms(self) -> float:
        return (perf_counter_ns() - self._start) / 1_000_000

    @staticmethod
    def utc_now() -> str:
        """Current UTC time as written into headers, key files and records."""
        return datetime.now(timezone.utc).isoformat(timespec='seconds')
