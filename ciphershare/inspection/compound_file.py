"""Reading the old Office container format (OLE2 compound file)."""
import struct
from collections import namedtuple

Entry = namedtuple('Entry', 'name kind start size')


class CompoundFile:
    """An OLE2 compound file is a small file system inside one file. Old Word,
    Excel and PowerPoint documents, Outlook messages and Windows installers
    use it. This class lists the streams and reads them; it never runs them.

    Raises ValueError for content that is not a readable compound file."""

    SIGNATURE = b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1'
    STORAGE, STREAM, ROOT = 1, 2, 5
    LAST_SECTOR = 0xFFFFFFFA
    MAX_ENTRIES = 2000
    MAX_TABLE_SECTORS = 2048
    MAX_STREAM_BYTES = 1024 * 1024
    MAX_MINI_BYTES = 8 * 1024 * 1024

    def __init__(self, data: bytes):
        if len(data) < 512 or data[:8] != self.SIGNATURE:
            raise ValueError('not a compound file')
        self._data = data
        sector_shift, mini_shift = struct.unpack_from('<HH', data, 30)
        if sector_shift not in (9, 12) or mini_shift != 6:
            raise ValueError('unusual sector size')
        self._sector = 1 << sector_shift
        (_, table_count, directory_start, _, self._cutoff, mini_table_start, mini_table_count,
         more_start, more_count) = struct.unpack_from('<IIIIIIIII', data, 40)
        table_sectors = [sector for sector in struct.unpack_from('<109I', data, 76)
                         if sector <= self.LAST_SECTOR]
        per_sector = self._sector // 4
        for _ in range(min(more_count, self.MAX_TABLE_SECTORS)):
            if more_start > self.LAST_SECTOR:
                break
            block = self._sector_bytes(more_start)
            if len(block) < self._sector:
                break
            values = struct.unpack(f'<{per_sector}I', block)
            table_sectors.extend(value for value in values[:-1] if value <= self.LAST_SECTOR)
            more_start = values[-1]
        table = bytearray()
        for sector in table_sectors[:min(table_count, self.MAX_TABLE_SECTORS)]:
            table += self._sector_bytes(sector).ljust(self._sector, b'\xff')
        self._table = struct.unpack(f'<{len(table) // 4}I', bytes(table))
        self.entries = self._directory(self._chain(directory_start, self.MAX_ENTRIES * 128))
        root = self.entries[0] if self.entries and self.entries[0].kind == self.ROOT else None
        self._mini = self._chain(root.start, min(root.size, self.MAX_MINI_BYTES)) if root else b''
        mini_table = self._chain(mini_table_start, min(mini_table_count, self.MAX_TABLE_SECTORS) * self._sector)
        self._mini_table = struct.unpack(f'<{len(mini_table) // 4}I', mini_table[:len(mini_table) // 4 * 4])

    def _sector_bytes(self, sector: int) -> bytes:
        start = (sector + 1) * self._sector
        return self._data[start:start + self._sector]

    def _chain(self, start: int, limit: int) -> bytes:
        """The sectors of one stream joined together, at most ``limit`` bytes."""
        parts, sector, taken = [], start, 0
        while sector < len(self._table) and taken < limit:
            parts.append(self._sector_bytes(sector))
            taken += self._sector
            sector = self._table[sector]
        return b''.join(parts)[:limit]

    def _directory(self, raw: bytes) -> list:
        entries = []
        for offset in range(0, len(raw) - 127, 128):
            name_bytes, kind = struct.unpack_from('<HB', raw, offset + 64)
            if kind not in (self.STORAGE, self.STREAM, self.ROOT) or not 2 <= name_bytes <= 64:
                if offset == 0:
                    raise ValueError('no root entry')
                continue
            name = raw[offset:offset + name_bytes - 2].decode('utf-16-le', 'replace')
            start, size = struct.unpack_from('<IQ', raw, offset + 116)
            entries.append(Entry(name, kind, start, size if self._sector == 4096 else size & 0xFFFFFFFF))
        if not entries:
            raise ValueError('empty directory')
        return entries

    # ------------------------------------------------------------ questions
    def names(self) -> list:
        """Names of every stream and folder, as written in the file."""
        return [entry.name for entry in self.entries[1:]]

    def has(self, name: str) -> bool:
        wanted = name.lower()
        return any(entry.name.lower() == wanted for entry in self.entries[1:])

    def read(self, name: str, limit: int = None) -> bytes:
        """The start of the first stream called ``name`` (empty if there is none)."""
        limit = self.MAX_STREAM_BYTES if limit is None else limit
        wanted = name.lower()
        for entry in self.entries[1:]:
            if entry.kind == self.STREAM and entry.name.lower() == wanted:
                size = min(entry.size, limit)
                if entry.size >= self._cutoff:
                    return self._chain(entry.start, size)
                parts, sector, taken = [], entry.start, 0
                while sector < len(self._mini_table) and taken < size:
                    parts.append(self._mini[sector * 64:sector * 64 + 64])
                    taken += 64
                    sector = self._mini_table[sector]
                return b''.join(parts)[:size]
        return b''
