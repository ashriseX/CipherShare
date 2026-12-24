"""Background work that would otherwise keep a request waiting."""
import sys
import threading
import time
import traceback

from ..errors import CipherShareError
from .job import Job


class JobRunner:
    """Runs benchmarks and attacks on their own threads and keeps their results
    for a few minutes."""

    MAX_RUNNING = 2
    KEEP_SECONDS = 600

    def __init__(self):
        self._jobs = {}
        self._lock = threading.Lock()

    def start(self, kind: str, work) -> Job:
        """``work(job)`` returns the result; it should watch ``job.cancel_event``."""
        with self._lock:
            self._forget_old()
            if sum(job.state == 'running' for job in self._jobs.values()) >= self.MAX_RUNNING:
                raise CipherShareError('Another analysis is still running. Wait for it or cancel it first.')
            job = Job(kind)
            self._jobs[job.id] = job
        threading.Thread(target=self._run, args=(job, work), name=f'job-{kind}', daemon=True).start()
        return job

    @staticmethod
    def _run(job: Job, work):
        try:
            result = work(job)
        except CipherShareError as ex:
            job.finish('cancelled' if job.cancel_event.is_set() else 'error', error=str(ex))
        except Exception as ex:
            traceback.print_exc(file=sys.stderr)
            job.finish('error', error=f'Unexpected problem ({type(ex).__name__}).')
        else:
            job.finish('done', result=result)

    def _forget_old(self):
        cutoff = time.monotonic() - self.KEEP_SECONDS
        for job_id in [i for i, job in self._jobs.items()
                       if job.finished_at is not None and job.finished_at < cutoff]:
            del self._jobs[job_id]

    def get(self, job_id) -> Job:
        with self._lock:
            job = self._jobs.get(job_id) if isinstance(job_id, str) else None
        if job is None:
            raise CipherShareError('This analysis is no longer available. Start it again.')
        return job

    def cancel(self, job_id) -> Job:
        job = self.get(job_id)
        job.cancel_event.set()
        return job

    def cancel_all(self):
        with self._lock:
            for job in self._jobs.values():
                job.cancel_event.set()
