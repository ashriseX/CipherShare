"""The details a camera or editor stores inside a picture (EXIF)."""
import struct


class PictureDetails:
    """Reads the camera, software, date and location fields of an EXIF block."""

    FIELDS = {0x010F: 'Camera make', 0x0110: 'Camera model', 0x0131: 'Software', 0x0132: 'Date in the file',
              0x013B: 'Artist', 0x8298: 'Copyright', 0x010E: 'Description'}
    MORE_DETAILS, LOCATION = 0x8769, 0x8825
    TAKEN = 0x9003
    MAX_FIELDS = 200

    def __init__(self, block: bytes):
        self._block = block
        self._order = '<'
        self.values = []            # (label, value)
        self.location = ''
        try:
            self._read()
        except (struct.error, IndexError, ValueError, ZeroDivisionError):
            pass

    def _read(self):
        block = self._block
        if block[:2] == b'MM':
            self._order = '>'
        elif block[:2] != b'II':
            return
        first, = struct.unpack_from(self._order + 'I', block, 4)
        fields = self._fields(first)
        for tag, label in self.FIELDS.items():
            if tag in fields:
                self.values.append((label, self._text(fields[tag])))
        if self.MORE_DETAILS in fields:
            more = self._fields(self._number(fields[self.MORE_DETAILS]))
            if self.TAKEN in more:
                self.values.append(('Taken', self._text(more[self.TAKEN])))
        if self.LOCATION in fields:
            place = self._fields(self._number(fields[self.LOCATION]))
            if 2 in place and 4 in place:
                latitude, longitude = self._degrees(place[2]), self._degrees(place[4])
                north = (self._text(place[1]) if 1 in place else '')[:1] or 'N'
                east = (self._text(place[3]) if 3 in place else '')[:1] or 'E'
                self.location = f'{latitude:.5f}° {north}, {longitude:.5f}° {east}'

    def _fields(self, offset: int) -> dict:
        """tag -> (type, count, the four value bytes)."""
        block, fields = self._block, {}
        count, = struct.unpack_from(self._order + 'H', block, offset)
        for index in range(min(count, self.MAX_FIELDS)):
            start = offset + 2 + index * 12
            tag, kind, amount = struct.unpack_from(self._order + 'HHI', block, start)
            fields[tag] = (kind, amount, block[start + 8:start + 12])
        return fields

    def _number(self, field) -> int:
        kind, _, raw = field
        if kind == 3:                   # a 16-bit number
            return struct.unpack(self._order + 'H', raw[:2])[0]
        return struct.unpack(self._order + 'I', raw[:4])[0]

    def _text(self, field) -> str:
        kind, amount, raw = field
        if kind != 2:
            return ''
        amount = min(amount, 300)
        if amount > 4:
            start, = struct.unpack(self._order + 'I', raw)
            raw = self._block[start:start + amount]
        return raw[:amount].split(b'\x00', 1)[0].decode('utf-8', 'replace').strip()

    def _degrees(self, field) -> float:
        kind, amount, raw = field
        if kind != 5 or amount != 3:
            raise ValueError('not a position')
        start, = struct.unpack(self._order + 'I', raw)
        parts = struct.unpack_from(self._order + '6I', self._block, start)
        return parts[0] / parts[1] + parts[2] / parts[3] / 60 + parts[4] / parts[5] / 3600
