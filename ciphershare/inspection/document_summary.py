"""The "summary information" of an old-format Office file."""
import struct
from datetime import datetime, timedelta, timezone


class DocumentSummary:
    """Title, author and dates as stored in the SummaryInformation stream."""

    LABELS = {2: 'Title', 3: 'Subject', 4: 'Author', 8: 'Last saved by', 12: 'Created',
              13: 'Last changed', 18: 'Made with'}
    TEXT, WIDE_TEXT, TIME = 30, 31, 64
    EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)

    @classmethod
    def read(cls, stream: bytes) -> list:
        """(label, value) pairs; empty when the stream cannot be understood."""
        try:
            return cls._read(stream)
        except (struct.error, ValueError, OverflowError):
            return []

    @classmethod
    def _read(cls, stream: bytes) -> list:
        if len(stream) < 48 or stream[:2] != b'\xfe\xff':
            return []
        section, = struct.unpack_from('<I', stream, 44)
        _, count = struct.unpack_from('<II', stream, section)
        offsets = dict(struct.unpack_from('<II', stream, section + 8 + index * 8)
                       for index in range(min(count, 64)))
        codepage = 'cp1252'
        if 1 in offsets:
            number = struct.unpack_from('<IH', stream, section + offsets[1])[1]
            codepage = 'utf-8' if number == 65001 else f'cp{number}'
        found = []
        for identifier, label in cls.LABELS.items():
            if identifier not in offsets:
                continue
            start = section + offsets[identifier]
            kind, = struct.unpack_from('<I', stream, start)
            if kind == cls.TEXT:
                length, = struct.unpack_from('<I', stream, start + 4)
                raw = stream[start + 8:start + 8 + min(length, 600)]
                try:
                    value = raw.decode(codepage, 'replace')
                except LookupError:
                    value = raw.decode('latin-1')
            elif kind == cls.WIDE_TEXT:
                length, = struct.unpack_from('<I', stream, start + 4)
                value = stream[start + 8:start + 8 + min(length, 300) * 2].decode('utf-16-le', 'replace')
            elif kind == cls.TIME:
                ticks, = struct.unpack_from('<Q', stream, start + 4)
                if not ticks:
                    continue
                value = (cls.EPOCH + timedelta(microseconds=ticks // 10)).strftime('%Y-%m-%d %H:%M')
            else:
                continue
            value = value.split('\x00', 1)[0].strip()
            if value:
                found.append((label, value))
        return found
