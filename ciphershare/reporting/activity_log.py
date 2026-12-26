"""What was done in this session, for the reports page and CSV export."""
import csv
import io
import threading

from ..stopwatch import Stopwatch


class ActivityLog:
    """Measurements and outcomes of the session. Kept in memory only; keys and
    file contents are never recorded."""

    FIELDS = ['timestamp_utc', 'action', 'algorithm', 'file_bytes', 'cipher_ms',
              'auth_ms', 'total_ms', 'attempts', 'budget_seconds', 'outcome', 'details']
    MAX_RECORDS = 2000
    FORMULA_STARTS = ('=', '+', '-', '@', '\t', '\r', '\n')

    def __init__(self):
        self._records = []
        self._lock = threading.Lock()

    def add(self, action, algorithm, file_bytes, metrics=None, outcome='success',
            details='', attempts='', budget_seconds='') -> dict:
        metrics = metrics or {}
        record = {'timestamp_utc': Stopwatch.utc_now(), 'action': action, 'algorithm': algorithm,
                  'file_bytes': file_bytes,
                  'cipher_ms': round(metrics.get('cipher_ms', 0), 5),
                  'auth_ms': round(metrics.get('auth_ms', 0), 5),
                  'total_ms': round(metrics.get('total_ms', 0), 5),
                  'attempts': attempts, 'budget_seconds': budget_seconds,
                  'outcome': outcome, 'details': details}
        with self._lock:
            self._records.append(record)
            # Keep only the newest MAX_RECORDS records: delete everything before them.
            del self._records[:-self.MAX_RECORDS]
        return record

    def records(self) -> list:
        with self._lock:
            return list(self._records)

    @classmethod
    def protect_cell(cls, value) -> str:
        """Stop a spreadsheet from running a cell as a formula."""
        text = str(value)
        return "'" + text if text.startswith(cls.FORMULA_STARTS) else text

    def to_csv(self) -> str:
        """The records as CSV text (with a byte-order mark, so Excel reads UTF-8)."""
        out = io.StringIO(newline='')
        writer = csv.DictWriter(out, fieldnames=self.FIELDS, extrasaction='ignore')
        writer.writeheader()
        for record in self.records():
            writer.writerow({name: self.protect_cell(record.get(name, '')) for name in self.FIELDS})
        return '\ufeff' + out.getvalue()
