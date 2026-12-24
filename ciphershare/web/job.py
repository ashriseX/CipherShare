"""One piece of background work."""
import secrets
import threading
import time


class Job:
    """A benchmark or an attack running on its own thread. The page polls it."""

    def __init__(self, kind: str):
        self.id = secrets.token_urlsafe(12)
        self.kind = kind
        self.state = 'running'          # running, done, error, cancelled
        self.done = 0
        self.total = 0
        self.result = None
        self.error = ''
        self.cancel_event = threading.Event()
        self.finished_at = None

    def progress(self, done, total):
        self.done, self.total = done, total

    def finish(self, state, result=None, error=''):
        self.result, self.error = result, error
        self.state = state
        self.finished_at = time.monotonic()

    def snapshot(self) -> dict:
        view = {'job': self.id, 'kind': self.kind, 'state': self.state,
                'done': self.done, 'total': self.total}
        if self.state == 'done':
            view['result'] = self.result
        elif self.state != 'running':
            view['error'] = self.error
        return view
