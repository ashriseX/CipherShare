"""Reading the list of files inside a ZIP archive."""
import io
import struct
import zipfile
from dataclasses import dataclass


@dataclass(frozen=True)
class ZipEntry:
    name: str
    packed_bytes: int
    unpacked_bytes: int
    encrypted: bool

    @property
    def is_folder(self) -> bool:
        return self.name.endswith('/')


class ZipDirectory:
    """The table of contents of a ZIP archive, read without unpacking anything.

    The table is walked by hand with fixed limits, because an archive made to
    cause trouble can claim millions of entries."""

    MAX_ENTRIES = 5000
    MAX_MEMBER_BYTES = 1024 * 1024
    END_RECORD = b'PK\x05\x06'
    END_RECORD_64 = b'PK\x06\x06'
    ENTRY = b'PK\x01\x02'

    def __init__(self, data: bytes):
        self._data = data
        self.entries = []
        self.truncated = False          # more entries than MAX_ENTRIES
        self.readable = False           # a table of contents was found
        self._read()

    def _read(self):
        data = self._data
        end = data.rfind(self.END_RECORD, max(0, len(data) - 66000))
        if end < 0 or end + 22 > len(data):
            return
        size, offset = struct.unpack_from('<II', data, end + 12)
        if offset == 0xFFFFFFFF or size == 0xFFFFFFFF:              # ZIP64
            end64 = data.rfind(self.END_RECORD_64, 0, end)
            if end64 < 0 or end64 + 56 > len(data):
                return
            size, offset = struct.unpack_from('<QQ', data, end64 + 40)
        if offset > len(data):
            return
        # Files with data in front of the archive (self-extractors) shift every offset.
        if data[offset:offset + 4] != self.ENTRY:
            offset = end - size
            if offset < 0 or data[offset:offset + 4] != self.ENTRY:
                self.readable = size == 0
                return
        self.readable = True
        position = offset
        while position + 46 <= len(data) and data[position:position + 4] == self.ENTRY:
            if len(self.entries) >= self.MAX_ENTRIES:
                self.truncated = True
                return
            flags, = struct.unpack_from('<H', data, position + 8)
            packed, unpacked, name_length, extra_length, comment_length = struct.unpack_from(
                '<IIHHH', data, position + 20)
            raw_name = data[position + 46:position + 46 + name_length]
            if packed == 0xFFFFFFFF or unpacked == 0xFFFFFFFF:      # sizes kept in the ZIP64 extra field
                packed, unpacked = self._sizes_64(
                    data[position + 46 + name_length:position + 46 + name_length + extra_length],
                    packed, unpacked)
            name = raw_name.decode('utf-8' if flags & 0x800 else 'cp437', 'replace')
            self.entries.append(ZipEntry(name, packed, unpacked, bool(flags & 1)))
            position += 46 + name_length + extra_length + comment_length

    @staticmethod
    def _sizes_64(extra: bytes, packed: int, unpacked: int):
        position = 0
        while position + 4 <= len(extra):
            tag, length = struct.unpack_from('<HH', extra, position)
            if tag == 1:
                values = extra[position + 4:position + 4 + length]
                index = 0
                if unpacked == 0xFFFFFFFF and index + 8 <= len(values):
                    unpacked, = struct.unpack_from('<Q', values, index)
                    index += 8
                if packed == 0xFFFFFFFF and index + 8 <= len(values):
                    packed, = struct.unpack_from('<Q', values, index)
                return packed, unpacked
            position += 4 + length
        return packed, unpacked

    # ------------------------------------------------------------ questions
    def names(self) -> list:
        return [entry.name for entry in self.entries]

    def has(self, name: str) -> bool:
        return any(entry.name == name for entry in self.entries)

    def has_folder(self, prefix: str) -> bool:
        return any(entry.name.startswith(prefix) for entry in self.entries)

    def read(self, name: str, limit: int = None) -> bytes:
        """The start of one unencrypted member, unpacked in memory. Empty when
        it cannot be read."""
        limit = self.MAX_MEMBER_BYTES if limit is None else limit
        if self.truncated or not any(entry.name == name and not entry.encrypted for entry in self.entries):
            return b''
        try:
            with zipfile.ZipFile(io.BytesIO(self._data)) as archive:
                with archive.open(name) as member:
                    return member.read(limit)
        except Exception:       # a damaged or deliberately broken archive
            return b''
