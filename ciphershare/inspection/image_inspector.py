"""Reading a picture without displaying it."""
import struct

from .content_inspector import ContentInspector
from .file_type_detector import FileTypeDetector
from .inspection_report import InspectionReport
from .picture_details import PictureDetails


class ImageInspector(ContentInspector):
    """Reads a picture's size and the details stored with it, and checks
    whether anything is attached after the picture ends."""

    KINDS = ('png', 'jpeg', 'gif', 'bmp', 'webp')
    PNG_NOTES = ('Software', 'Author', 'Title', 'Description', 'Comment', 'Copyright', 'Creation Time', 'Source')
    HUGE_PIXELS = 250_000_000

    def handles(self, kind) -> bool:
        return kind.key in self.KINDS

    def inspect(self, data: bytes, report: InspectionReport) -> None:
        readers = {'png': self._png, 'jpeg': self._jpeg, 'gif': self._gif, 'bmp': self._bmp,
                   'webp': self._webp}
        width, height, end = readers[report.kind.key](data, report)
        if width and height:
            report.describe('Picture size', f'{width:,} × {height:,} pixels')
            if width * height > self.HUGE_PIXELS:
                report.warn('Enormous picture',
                            'A picture this large can freeze or crash the program that opens it.')
        if end:
            self._after_end(data, end, report)

    # ------------------------------------------------------------ shared
    @staticmethod
    def _details(block: bytes, report):
        details = PictureDetails(block)
        for label, value in details.values:
            report.describe(label, value)
        if details.location:
            report.describe('Location stored in it', details.location)
            report.note('Stores the place where the photo was taken',
                        'The picture carries map coordinates. This is a privacy matter, not a danger: '
                        'anyone you pass the photo to can read them.')

    @staticmethod
    def _after_end(data, end, report):
        extra = data[end:]
        if len(extra.strip(b'\x00\r\n\t ')) <= 16:
            return
        attached = FileTypeDetector().detect(extra.lstrip(b'\x00\r\n\t '))
        if attached.key not in ('binary', 'text', 'empty'):
            report.warn(f'Another file is attached after the picture: {attached.label}',
                        f'{len(extra):,} bytes follow the end of the picture. A viewer shows only the '
                        'picture; the attached part is hidden from sight.')
        else:
            report.note(f'{len(extra):,} bytes of extra data follow the end of the picture',
                        'Some cameras and editors add data there, and it is also a way to hide things.')

    # ------------------------------------------------------------ formats
    def _png(self, data, report):
        width = height = end = 0
        position, chunks = 8, 0
        while position + 12 <= len(data) and chunks < 5000:
            length, kind = struct.unpack_from('>I4s', data, position)
            body = data[position + 8:position + 8 + length]
            if kind == b'IHDR' and length >= 8:
                width, height = struct.unpack_from('>II', body)
            elif kind == b'tEXt' and b'\x00' in body:
                key, value = body.split(b'\x00', 1)
                if key.decode('latin-1') in self.PNG_NOTES:
                    report.describe(key.decode('latin-1'), value[:300].decode('latin-1'))
            elif kind == b'eXIf':
                self._details(body, report)
            elif kind == b'IEND':
                end = position + 12
                break
            position += 12 + length
            chunks += 1
        return width, height, end

    def _jpeg(self, data, report):
        width = height = 0
        position, segments = 2, 0
        while position + 4 <= len(data) and segments < 500 and data[position] == 0xFF:
            marker = data[position + 1]
            if marker == 0xFF:
                position += 1
                continue
            if marker in (0xD8, 0x01) or 0xD0 <= marker <= 0xD7:
                position += 2
                continue
            if marker == 0xD9:
                break
            length, = struct.unpack_from('>H', data, position + 2)
            body = data[position + 4:position + 2 + length]
            if marker == 0xE1 and body[:6] == b'Exif\x00\x00':
                self._details(body[6:], report)
            elif 0xC0 <= marker <= 0xCF and marker not in (0xC4, 0xC8, 0xCC) and len(body) >= 5:
                height, width = struct.unpack_from('>HH', body, 1)
            elif marker == 0xFE:
                report.describe('Comment', body[:300].decode('utf-8', 'replace'))
            if marker == 0xDA:
                break
            position += 2 + length
            segments += 1
        last = data.rfind(b'\xff\xd9')
        return width, height, last + 2 if last > 0 else 0

    def _gif(self, data, report):
        if len(data) < 13:
            return 0, 0, 0
        width, height, flags = struct.unpack_from('<HHB', data, 6)
        position = 13 + (3 * (2 << (flags & 7)) if flags & 0x80 else 0)
        for _ in range(200000):
            if position >= len(data):
                return width, height, 0
            block = data[position]
            if block == 0x3B:
                return width, height, position + 1
            if block == 0x21:
                position += 2
            elif block == 0x2C:
                if position + 10 > len(data):
                    return width, height, 0
                local = data[position + 9]
                position += 10 + (3 * (2 << (local & 7)) if local & 0x80 else 0) + 1
            else:
                return width, height, 0
            while position < len(data) and data[position]:
                position += data[position] + 1
            position += 1
        return width, height, 0

    def _bmp(self, data, report):
        if len(data) < 26:
            return 0, 0, 0
        size, = struct.unpack_from('<I', data, 2)
        width, height = struct.unpack_from('<ii', data, 18)
        return abs(width), abs(height), size if 26 <= size <= len(data) else 0

    def _webp(self, data, report):
        if len(data) < 30:
            return 0, 0, 0
        size, = struct.unpack_from('<I', data, 4)
        end = 8 + size + (size & 1)
        kind = data[12:16]
        width = height = 0
        if kind == b'VP8X':
            width = 1 + int.from_bytes(data[24:27], 'little')
            height = 1 + int.from_bytes(data[27:30], 'little')
        elif kind == b'VP8 ' and data[23:26] == b'\x9d\x01\x2a':
            width, height = (value & 0x3FFF for value in struct.unpack_from('<HH', data, 26))
        elif kind == b'VP8L':
            bits, = struct.unpack_from('<I', data, 21)
            width, height = (bits & 0x3FFF) + 1, ((bits >> 14) & 0x3FFF) + 1
        return width, height, end if end <= len(data) else 0
