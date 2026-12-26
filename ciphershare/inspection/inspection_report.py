"""What an inspection found out about one file."""
import hashlib
import re
from datetime import datetime

from ..analysis.text_statistics import TextStatistics
from .file_kind import FileKind
from .finding import Finding
from .severity import Severity


class InspectionReport:
    """Facts about a file (its properties) and the things worth a warning (its
    findings). Everything is read from the file; nothing in it is opened or run."""

    DANGER, CAUTION, CLEAR = 'danger', 'caution', 'clear'
    MAX_PROPERTIES = 40
    MAX_FINDINGS = 40
    MAX_VALUE_CHARS = 300
    ENTROPY_SAMPLE_BYTES = 4 * 1024 * 1024
    # characters that change how text is drawn, used to disguise names
    HIDDEN = re.compile('[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]')
    CONTROL = re.compile('[\x00-\x08\x0b-\x1f\x7f-\x9f]')

    def __init__(self, name: str, data: bytes, kind: FileKind):
        self.name = self.clean(name, 260)
        self.size = len(data)
        self.sha256 = hashlib.sha256(data).hexdigest()
        self.entropy = self.entropy_of(data)
        self.kind = kind
        self.opens_as = ''
        self.properties = []
        self.findings = []

    @classmethod
    def entropy_of(cls, data: bytes) -> float:
        """Bits per byte, 0 to 8. Large content is sampled in evenly spaced blocks."""
        if len(data) > cls.ENTROPY_SAMPLE_BYTES:
            block = cls.ENTROPY_SAMPLE_BYTES // 16
            step = (len(data) - block) // 15
            data = b''.join(data[index * step:index * step + block] for index in range(16))
        return TextStatistics.shannon_entropy_bytes(data)

    @classmethod
    def clean(cls, text, limit=None) -> str:
        """Text taken from a file, made safe to show: hidden characters are
        spelled out and control characters removed."""
        text = cls.HIDDEN.sub(cls._spell_out, str(text))
        text = ' '.join(cls.CONTROL.sub(' ', text).split())
        limit = cls.MAX_VALUE_CHARS if limit is None else limit
        return text if len(text) <= limit else text[:limit - 1] + '…'

    @staticmethod
    def _spell_out(match) -> str:
        """A hidden character written as its code, for example [U+202E]."""
        return f'[U+{ord(match.group()):04X}]'

    @staticmethod
    def when(text) -> str:
        """A date written the ISO way (2026-01-05T09:00:00Z), as people read it.
        Anything else is returned unchanged."""
        text = str(text).strip()
        if 'T' not in text.upper():         # a date alone needs no rewriting
            return text
        try:
            moment = datetime.fromisoformat(text.replace('Z', '+00:00').replace('z', '+00:00'))
        except ValueError:
            return text
        if moment.tzinfo is None:
            return moment.strftime('%Y-%m-%d %H:%M')
        offset = moment.strftime('%z')
        zone = 'UTC' if offset in ('+0000', '-0000') else f'UTC{offset[:3]}:{offset[3:]}'
        return moment.strftime('%Y-%m-%d %H:%M ') + zone

    # ------------------------------------------------------------ filling in
    def describe(self, label: str, value) -> None:
        """Record a fact about the file."""
        value = self.clean(value)
        if value and len(self.properties) < self.MAX_PROPERTIES:
            self.properties.append((label, value))

    def flag(self, severity: str, title: str, detail: str = '', topic: str = Finding.CONTENT) -> None:
        """Record something the user should know before opening the file."""
        title = self.clean(title)
        if any(finding.title == title for finding in self.findings):
            return
        if len(self.findings) < self.MAX_FINDINGS:
            self.findings.append(Finding(severity, title, self.clean(detail, 600), topic))

    def danger(self, title, detail='', topic=Finding.CONTENT):
        self.flag(Severity.DANGER, title, detail, topic)

    def warn(self, title, detail='', topic=Finding.CONTENT):
        self.flag(Severity.WARNING, title, detail, topic)

    def note(self, title, detail='', topic=Finding.CONTENT):
        self.flag(Severity.NOTE, title, detail, topic)

    # ------------------------------------------------------------ reading out
    def count(self, severity: str) -> int:
        return sum(1 for finding in self.findings if finding.severity == severity)

    @property
    def verdict(self) -> str:
        """danger: do not open. caution: it can do things when opened. clear: no
        warning signs, which is not the same as proof that the file is safe."""
        if self.count(Severity.DANGER):
            return self.DANGER
        if self.count(Severity.WARNING):
            return self.CAUTION
        return self.CLEAR

    def to_dict(self) -> dict:
        findings = sorted(self.findings, key=lambda finding: Severity.rank(finding.severity))
        return {'name': self.name, 'size': self.size, 'sha256': self.sha256,
                'entropy': round(self.entropy, 2), 'kind': self.kind.to_dict(),
                'opens_as': self.opens_as, 'verdict': self.verdict,
                'properties': [{'label': label, 'value': value} for label, value in self.properties],
                'findings': [finding.to_dict() for finding in findings]}
