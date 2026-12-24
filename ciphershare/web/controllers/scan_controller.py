"""Checking a received file before it is opened."""
import threading

from ...errors import CipherShareError
from ...inspection.antivirus_result import AntivirusResult
from ...inspection.inspection_report import InspectionReport
from ...limits import Limits
from .controller import Controller


class ScanController(Controller):
    """Two checks on one file: what CipherShare can read from it, and what the
    antivirus built into Windows says about it. The file is never opened or
    run, and neither check sends it anywhere."""

    VERDICTS = {InspectionReport.DANGER: 'do not open', InspectionReport.CAUTION: 'be careful',
                InspectionReport.CLEAR: 'no warning signs'}
    OUTCOMES = {AntivirusResult.CLEAN: 'no threats found', AntivirusResult.THREAT: 'THREAT FOUND',
                AntivirusResult.UNAVAILABLE: 'not available', AntivirusResult.FAILED: 'scan failed'}
    MAX_SCANS_AT_ONCE = 2
    WAIT_SECONDS = 30

    def __init__(self, services):
        super().__init__(services)
        self._scanning = threading.BoundedSemaphore(self.MAX_SCANS_AT_ONCE)

    def routes(self):
        return {'scan/inspect': self.inspect, 'scan/antivirus': self.antivirus}

    @staticmethod
    def _file(inputs):
        return inputs.text('name', 'file', limit=400), inputs.file_bytes(limit=Limits.MAX_SCAN_BYTES)

    def inspect(self, inputs):
        """What the file is, the details stored in it and what it can do when opened."""
        name, data = self._file(inputs)
        report = self.services.inspector.inspect(name, data)
        # The file name stays out of the activity log; its kind is enough.
        found = len(report.findings)
        self.services.log.add('scan', report.kind.label, len(data), outcome=self.VERDICTS[report.verdict],
                              details=f'{found} finding{"" if found == 1 else "s"}' if found else '')
        return {'report': report.to_dict()}

    def antivirus(self, inputs):
        """The verdict of Microsoft Defender on the same file."""
        name, data = self._file(inputs)
        if not self._scanning.acquire(timeout=self.WAIT_SECONDS):
            raise CipherShareError('Other antivirus checks are still running. Try again in a moment.')
        try:
            result = self.services.antivirus.scan(name, data)
        finally:
            self._scanning.release()
        self.services.log.add('antivirus scan', result.engine, len(data),
                              {'total_ms': result.seconds * 1000}, outcome=self.OUTCOMES[result.status],
                              details=', '.join(result.threats)[:160] or result.detail[:160])
        return {'antivirus': result.to_dict()}
