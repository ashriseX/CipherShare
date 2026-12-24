"""Whether a CipherShare window is open."""
import threading


class Presence:
    """Each open page holds one connection. When the last one has been gone for
    a few seconds (long enough to cover a reload) ``on_empty`` is called, which
    is how the program knows to stop after its window is closed."""

    GRACE_SECONDS = 5.0

    def __init__(self, on_empty=None):
        self._on_empty = on_empty
        self._count = 0
        self._timer = None
        self._lock = threading.Lock()

    @property
    def count(self) -> int:
        return self._count

    def enter(self):
        with self._lock:
            self._count += 1
            if self._timer:
                self._timer.cancel()
                self._timer = None

    def leave(self):
        with self._lock:
            self._count = max(0, self._count - 1)
            if self._count == 0 and self._on_empty:
                self._timer = threading.Timer(self.GRACE_SECONDS, self._check)
                self._timer.daemon = True
                self._timer.start()

    def _check(self):
        with self._lock:
            empty = self._count == 0
            self._timer = None
        if empty:
            self._on_empty()
