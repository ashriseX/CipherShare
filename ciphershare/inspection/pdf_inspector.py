"""Reading a PDF document without opening it."""
import re
import zlib
from collections import Counter

from .content_inspector import ContentInspector
from .finding import Finding
from .inspection_report import InspectionReport
from .web_addresses import WebAddresses


class PdfInspector(ContentInspector):
    """Looks for the active parts of a PDF: scripts, actions that run on
    opening, attached files and forms that send data away."""

    NAMES = re.compile(rb'/(JavaScript|JS|OpenAction|AA|Launch|EmbeddedFile|RichMedia|XFA|SubmitForm|GoToR'
                       rb'|GoToE|Encrypt|URI|AcroForm)(?![A-Za-z0-9])')
    ESCAPED = re.compile(rb'#([0-9A-Fa-f]{2})')
    PAGE = re.compile(rb'/Type\s*/Page(?![A-Za-z])')
    LINK_START = re.compile(rb'/URI\s*\(')
    LINK = re.compile(rb'/URI\s*\(((?:\\.|[^\\)]){1,400})\)')
    INFO_POINTER = re.compile(rb'/Info\s+(\d{1,9})\s+(\d{1,5})\s+R')
    FIELD_START = re.compile(rb'/(?:Title|Author|Subject|Creator|Producer|CreationDate|ModDate)\s*[(<]')
    FIELD = re.compile(rb'/(Title|Author|Subject|Creator|Producer|CreationDate|ModDate)\s*'
                       rb'(\((?:\\.|[^\\)]){0,400}\)|<[0-9A-Fa-f\s]{2,800}>)')
    LABELS = {'Title': 'Title', 'Author': 'Author', 'Subject': 'Subject', 'Creator': 'Made with',
              'Producer': 'PDF software', 'CreationDate': 'Created', 'ModDate': 'Last changed'}
    MAX_STREAMS = 400
    STREAM_BYTES = 1024 * 1024
    UNPACK_BUDGET = 16 * 1024 * 1024
    MAX_ESCAPES = 100000
    MAX_CANDIDATES = 2000           # places where a link or a detail might start

    def handles(self, kind) -> bool:
        return kind.key == 'pdf'

    def inspect(self, data: bytes, report: InspectionReport) -> None:
        start = data.find(b'%PDF-')
        report.describe('PDF version', data[start + 5:start + 8].decode('latin-1'))
        if start > 0:
            report.note(f'{start:,} bytes of other data come before the PDF starts',
                        'A file can be made to look like two kinds at once this way.')
        parts = self._parts(data)
        counts = Counter()
        for part in parts:
            counts.update(Counter(self.NAMES.findall(part)))
        counts = Counter({name.decode('ascii'): number for name, number in counts.items()})
        pages = sum(len(self.PAGE.findall(part)) for part in parts)
        if pages:
            report.describe('Pages', pages)
        self._metadata(parts, report)
        self._links(parts, counts, report)
        self._behaviour(counts, report)
        end = data.rfind(b'%%EOF')
        if end >= 0 and len(data[end + 5:].strip()) > 1024:
            report.note(f'{len(data) - end - 5:,} bytes of extra data follow the end of the document')

    # ------------------------------------------------------------ parts
    def _parts(self, data: bytes) -> list:
        """The file itself plus the unpacked content of its compressed streams,
        with names written as hexadecimal escapes spelled out."""
        parts = [data]
        budget, position, streams = self.UNPACK_BUDGET, 0, 0
        while streams < self.MAX_STREAMS and budget > 0:
            start = data.find(b'stream', position)
            if start < 0:
                break
            body = start + 6
            if data[body:body + 2] == b'\r\n':
                body += 2
            elif data[body:body + 1] == b'\n':
                body += 1
            else:
                position = body
                continue
            end = data.find(b'endstream', body)
            if end < 0:
                break
            position = end + 9
            streams += 1
            try:
                unpacked = zlib.decompressobj().decompress(data[body:end], min(budget, self.STREAM_BYTES))
            except zlib.error:
                continue
            budget -= len(unpacked)
            parts.append(unpacked)
        return [self.ESCAPED.sub(self._hex_escape, part, self.MAX_ESCAPES) for part in parts]

    @staticmethod
    def _hex_escape(match) -> bytes:
        """In a PDF name, #41 stands for the byte 0x41."""
        return bytes([int(match.group(1), 16)])

    @staticmethod
    def _octal_escape(match) -> bytes:
        """In a PDF string, \\101 stands for the byte with octal code 101."""
        return bytes([int(match.group(1), 8) & 255])

    @staticmethod
    def _letter_escape(match) -> bytes:
        """In a PDF string, \\n, \\r and \\t are line breaks and tabs (shown as a
        space); a backslash before anything else stands for that character."""
        character = match.group(1)
        return b' ' if character in (b'n', b'r', b't') else character

    def _matches(self, start, pattern, part):
        """Matches of ``pattern`` at the first places where ``start`` matches.
        Trying the full pattern everywhere would be slow on a file built to
        have millions of near-misses."""
        for number, candidate in enumerate(start.finditer(part)):
            if number >= self.MAX_CANDIDATES:
                return
            match = pattern.match(part, candidate.start())
            if match:
                yield match

    @staticmethod
    def _text(raw: bytes) -> str:
        """A PDF string as text."""
        if raw.startswith(b'<'):
            try:
                value = bytes.fromhex(re.sub(rb'\s', b'', raw[1:-1]).decode('ascii'))
            except ValueError:
                return ''
        else:
            value = re.sub(rb'\\([0-7]{1,3})', PdfInspector._octal_escape, raw[1:-1])
            value = re.sub(rb'\\(.)', PdfInspector._letter_escape, value, flags=re.DOTALL)
        if value.startswith(b'\xfe\xff'):
            return value[2:].decode('utf-16-be', 'replace')
        return value.decode('utf-8', 'replace') if value.startswith(b'\xef\xbb\xbf') else value.decode('latin-1')

    @staticmethod
    def _date(text: str) -> str:
        match = re.match(r"D:(\d{4})(\d{2})?(\d{2})?(\d{2})?(\d{2})?", text)
        if not match:
            return text
        year, month, day, hour, minute = match.groups()
        result = year + (f'-{month}' if month else '') + (f'-{day}' if month and day else '')
        return result + (f' {hour}:{minute}' if hour and minute else '')

    def _metadata(self, parts, report):
        found = {}
        pointer = self.INFO_POINTER.search(parts[0])
        if pointer:
            number, generation = int(pointer.group(1)), int(pointer.group(2))
            for part in parts:
                where = re.search(rb'(?<![0-9])%d\s+%d\s+obj' % (number, generation), part)
                if where:
                    block = part[where.end():where.end() + 8192].split(b'endobj', 1)[0]
                    found = {match.group(1).decode(): match.group(2)
                             for match in self._matches(self.FIELD_START, self.FIELD, block)}
                    break
        if not found:
            # The details may sit in a compressed part with no object marker of their own.
            for part in parts:
                for match in self._matches(self.FIELD_START, self.FIELD, part):
                    if match.group(1) != b'Title':          # bookmarks use /Title too
                        found.setdefault(match.group(1).decode(), match.group(2))
        for key, label in self.LABELS.items():
            if key in found:
                text = self._text(found[key])
                report.describe(label, self._date(text) if key.endswith('Date') else text)

    def _links(self, parts, counts, report):
        addresses = WebAddresses()
        for part in parts:
            for match in self._matches(self.LINK_START, self.LINK, part):
                addresses.add(self._text(b'(' + match.group(1) + b')'))
        if counts['URI']:
            report.describe('Web links', f'{counts["URI"]}' + (f' ({addresses.summary()})' if addresses else ''))
        addresses.report_numeric(report, 'A link in this document')

    @staticmethod
    def _behaviour(counts, report):
        script = counts['JavaScript'] or counts['JS']
        automatic = counts['OpenAction'] or counts['AA']
        if script and automatic:
            report.warn('Runs a script by itself when the document is opened',
                        'The PDF contains JavaScript together with an action that starts without a '
                        'click. Forms use this, and so do documents that attack the PDF reader. Open it '
                        'only in an up-to-date reader or a web browser.', Finding.BEHAVIOUR)
        elif script:
            report.warn('Contains a script (JavaScript)',
                        'It can run in PDF readers that allow scripts. Web browsers ignore most of it.',
                        Finding.BEHAVIOUR)
        if counts['Launch']:
            report.danger('Can start a program on your computer',
                          'The PDF contains a "Launch" action, which asks the reader to run a program or '
                          'open another file. Ordinary documents have no reason to do this.',
                          Finding.BEHAVIOUR)
        if counts['EmbeddedFile']:
            report.warn('Carries another file inside it',
                        f'{counts["EmbeddedFile"]} attached file(s). An attachment can be anything, '
                        'including a program; it is not checked until it is saved out and scanned.',
                        Finding.BEHAVIOUR)
        if counts['SubmitForm']:
            report.warn('Can send what you type into its form to a website', '', Finding.BEHAVIOUR)
        if counts['GoToR'] or counts['GoToE']:
            report.note('Can open another document', '', Finding.BEHAVIOUR)
        if counts['RichMedia'] or counts['XFA']:
            report.note('Uses older interactive features (rich media or XFA forms)',
                        'These have been a frequent source of PDF reader weaknesses.', Finding.BEHAVIOUR)
        if counts['Encrypt']:
            report.note('Password-protected or encrypted',
                        'Its content is scrambled, so the checks here could only read part of it.')
