"""Asking Microsoft Defender whether a file is known malware."""
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from .antivirus_result import AntivirusResult


class DefenderScanner:
    """Runs the antivirus that ships with Windows over one file.

    The file is written to a private temporary folder under a neutral name,
    scanned with Defender's own command-line scanner and deleted again. It is
    never opened or run. Nothing leaves this computer."""

    ENGINE = 'Microsoft Defender'
    TIMEOUT_SECONDS = 60
    SCANNER = 'MpCmdRun.exe'
    BLOCKED_ON_WRITE = (225, 226)       # Windows refused the write: "the file contains a virus"
    THREAT = re.compile(r'^\s*Threat\s*:\s*(.+?)\s*$', re.MULTILINE)
    COUNT = re.compile(r'found\s+(\d+)\s+threats?', re.IGNORECASE)
    FAILURE = re.compile(r'hr\s*=\s*(0x[0-9A-Fa-f]+)')
    SAFE_ENDING = re.compile(r'^\.[A-Za-z0-9]{1,10}$')

    def __init__(self, program=None, enabled: bool = True):
        self.enabled = enabled
        self._program = Path(program) if program else self._find()

    @classmethod
    def _find(cls):
        """The newest copy of Defender's scanner on this computer, or None."""
        if sys.platform != 'win32':
            return None
        platform = Path(os.environ.get('ProgramData', r'C:\ProgramData')) / 'Microsoft' / 'Windows Defender' / 'Platform'
        versions = []
        try:
            for folder in platform.iterdir():
                numbers = tuple(int(part) for part in re.findall(r'\d+', folder.name))
                if numbers and (folder / cls.SCANNER).is_file():
                    versions.append((numbers, folder / cls.SCANNER))
        except OSError:
            pass
        if versions:
            return max(versions)[1]
        built_in = Path(os.environ.get('ProgramFiles', r'C:\Program Files')) / 'Windows Defender' / cls.SCANNER
        return built_in if built_in.is_file() else None

    @property
    def available(self) -> bool:
        return self.enabled and self._program is not None and self._program.is_file()

    def scan(self, name: str, data: bytes) -> AntivirusResult:
        if not self.enabled:
            return AntivirusResult(AntivirusResult.UNAVAILABLE, self.ENGINE,
                                   detail='The antivirus check is switched off for this run.')
        if not self.available:
            return AntivirusResult(AntivirusResult.UNAVAILABLE, self.ENGINE,
                                   detail='Microsoft Defender was not found on this computer.')
        started = time.monotonic()
        folder = Path(tempfile.mkdtemp(prefix='ciphershare-scan-'))
        ending = Path(str(name)).suffix
        copy = folder / ('file' + (ending if self.SAFE_ENDING.match(ending) else ''))
        try:
            try:
                copy.write_bytes(data)
            except OSError as problem:
                if getattr(problem, 'winerror', None) in self.BLOCKED_ON_WRITE:
                    return self._result(AntivirusResult.THREAT, started,
                                        threats=['blocked by real-time protection'])
                return self._result(AntivirusResult.FAILED, started,
                                    detail='The file could not be prepared for scanning.')
            try:
                done = subprocess.run(
                    [str(self._program), '-Scan', '-ScanType', '3', '-File', str(copy), '-DisableRemediation'],
                    capture_output=True, text=True, errors='replace', timeout=self.TIMEOUT_SECONDS,
                    creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
            except subprocess.TimeoutExpired:
                return self._result(AntivirusResult.FAILED, started, detail='The scan took too long.')
            except OSError:
                return self._result(AntivirusResult.FAILED, started,
                                    detail='Microsoft Defender could not be started.')
            return self.read(done.returncode, done.stdout or '', copy.exists(), started)
        finally:
            shutil.rmtree(folder, ignore_errors=True)

    def read(self, exit_code: int, output: str, copy_still_there: bool, started: float) -> AntivirusResult:
        """Turn the scanner's answer into a result."""
        threats = []
        for match in self.THREAT.finditer(output):
            if match.group(1) not in threats and len(threats) < 5:
                threats.append(match.group(1)[:120])
        count = self.COUNT.search(output)
        if threats or (count and int(count.group(1)) > 0):
            return self._result(AntivirusResult.THREAT, started, threats=threats or ['unnamed threat'])
        if not copy_still_there:
            # Real-time protection removed the copy before the scan could report on it.
            return self._result(AntivirusResult.THREAT, started, threats=['removed by real-time protection'])
        if exit_code == 0 and 'found no threats' in output.lower():
            return self._result(AntivirusResult.CLEAN, started)
        failure = self.FAILURE.search(output)
        return self._result(AntivirusResult.FAILED, started,
                            detail='Microsoft Defender could not scan the file'
                                   + (f' (code {failure.group(1)}).' if failure else '.'))

    def _result(self, status, started, threats=(), detail='') -> AntivirusResult:
        return AntivirusResult(status, self.ENGINE, list(threats), time.monotonic() - started, detail)
