"""The web addresses found inside a file."""
import re

from .inspection_report import InspectionReport


class WebAddresses:
    """Collects the sites a file points at, and notices the ones addressed by
    number instead of by name."""

    ADDRESS = re.compile(r'(?:https?|ftp)://[^\s"\'<>()\[\]{}\\^`|]{3,300}', re.IGNORECASE)
    HOST = re.compile(r'^[a-z][a-z0-9+.-]*://(?:[^@/\s]*@)?(\[[0-9a-f:.]+\]|[^/:?#\s]+)', re.IGNORECASE)
    NUMERIC = re.compile(r'^(?:\d{1,3}\.){3}\d{1,3}$|^\[|^0x[0-9a-f]+$|^\d{8,10}$', re.IGNORECASE)
    MAX_HOSTS = 40

    def __init__(self):
        self.hosts = []
        self.count = 0

    def __bool__(self):
        return bool(self.hosts)

    def add(self, address: str) -> None:
        match = self.HOST.match(str(address).strip())
        if not match:
            return
        self.count += 1
        host = match.group(1).lower().rstrip('.')
        if host and host not in self.hosts and len(self.hosts) < self.MAX_HOSTS:
            self.hosts.append(host)

    def scan(self, text: str, limit: int = 2000) -> 'WebAddresses':
        """Add every address written out in ``text``."""
        for index, match in enumerate(self.ADDRESS.finditer(text)):
            if index >= limit:
                break
            self.add(match.group())
        return self

    def numeric(self) -> list:
        return [host for host in self.hosts if self.NUMERIC.match(host)]

    def summary(self, limit: int = 6) -> str:
        shown = ', '.join(self.hosts[:limit])
        return shown + (f' and {len(self.hosts) - limit} more' if len(self.hosts) > limit else '')

    def report_numeric(self, report: InspectionReport, subject: str) -> None:
        numeric = self.numeric()
        if numeric:
            report.warn(f'{subject} points at a numeric internet address',
                        f'{", ".join(numeric[:4])}. Real services use names; a bare number is typical of '
                        'a temporary or hidden server.')
