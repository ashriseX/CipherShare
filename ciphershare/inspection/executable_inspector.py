"""Reading a Windows program without running it."""
import struct
from collections import namedtuple
from datetime import datetime, timezone

from .content_inspector import ContentInspector
from .finding import Finding
from .inspection_report import InspectionReport
from .severity import Severity

Section = namedtuple('Section', 'name virtual_size virtual_address raw_size raw_pointer flags')


class ExecutableInspector(ContentInspector):
    """Reads the header of a Windows program (a PE file): what it was built
    for, how it is packed, and which Windows functions it asks for. The list
    of functions shows what the program is able to do."""

    MACHINES = {0x14c: '32-bit', 0x8664: '64-bit', 0xaa64: '64-bit ARM', 0x1c0: '32-bit ARM',
                0x1c4: '32-bit ARM'}
    PACKERS = {'upx0': 'UPX', 'upx1': 'UPX', 'upx2': 'UPX', '.aspack': 'ASPack', '.adata': 'ASPack',
               '.themida': 'Themida', '.vmp0': 'VMProtect', '.vmp1': 'VMProtect', '.mpress1': 'MPRESS',
               '.mpress2': 'MPRESS', '.petite': 'Petite', '.enigma1': 'Enigma', '.enigma2': 'Enigma',
               '.nsp0': 'NsPack', '.nsp1': 'NsPack', 'pec2': 'PECompact', '.y0da': 'yoda'}
    NETWORK_LIBRARIES = ('ws2_32.dll', 'wsock32.dll', 'wininet.dll', 'winhttp.dll', 'urlmon.dll',
                         'dnsapi.dll', 'httpapi.dll')
    # (severity, how many must match, title, explanation, function names)
    ABILITIES = (
        (Severity.WARNING, 2, 'Can put its own code into other running programs',
         'It asks Windows for the functions used to write into another program\'s memory and run code '
         'there. Ordinary programs rarely need this; hiding inside another program is a common malware '
         'technique.',
         ('virtualallocex', 'writeprocessmemory', 'createremotethread', 'createremotethreadex',
          'ntunmapviewofsection', 'zwunmapviewofsection', 'queueuserapc', 'setthreadcontext',
          'ntwritevirtualmemory', 'rtlcreateuserthread')),
        (Severity.NOTE, 1, 'Can watch the keyboard and mouse',
         'Games and shortcut tools do this, and so do programs that record what you type.',
         ('setwindowshookex', 'getasynckeystate', 'registerrawinputdevices')),
        (Severity.NOTE, 1, 'Can download files from the internet', '',
         ('urldownloadtofile', 'urldownloadtocachefile', 'internetreadfile', 'winhttpreaddata',
          'internetopenurl')),
        (Severity.NOTE, 1, 'Can start other programs', '',
         ('createprocess', 'createprocessasuser', 'shellexecute', 'shellexecuteex', 'winexec')),
        (Severity.NOTE, 1, 'Can change Windows settings (the registry)', '',
         ('regsetvalue', 'regsetvalueex', 'regcreatekey', 'regcreatekeyex', 'regsetkeyvalue')),
        (Severity.NOTE, 1, 'Can install or control Windows services', '',
         ('createservice', 'startservice', 'controlservice')),
        (Severity.NOTE, 1, 'Can encrypt data', 'Used for secure connections, and also by ransomware.',
         ('cryptencrypt', 'bcryptencrypt')),
        (Severity.NOTE, 1, 'Checks whether it is being examined',
         'It can ask Windows whether a debugger is attached to it.',
         ('checkremotedebuggerpresent', 'ntqueryinformationprocess')),
        (Severity.NOTE, 2, 'Can raise its own privileges', 'Installers and system tools do this.',
         ('adjusttokenprivileges', 'lookupprivilegevalue')),
    )
    VERSION_FIELDS = (('CompanyName', 'Company named in the file'), ('ProductName', 'Product name'),
                      ('FileDescription', 'Description'), ('FileVersion', 'Version'),
                      ('OriginalFilename', 'Original file name'))
    RUNNABLE, WRITABLE = 0x20000000, 0x80000000      # section flags
    MAX_SECTIONS = 96
    MAX_LIBRARIES = 300
    MAX_FUNCTIONS = 8000
    SAMPLE_BYTES = 256 * 1024
    MAX_MEASURED_SECTIONS = 24

    def handles(self, kind) -> bool:
        return kind.key == 'pe'

    def inspect(self, data: bytes, report: InspectionReport) -> None:
        if len(data) < 64:
            report.note('Too short to be a working program')
            return
        header, = struct.unpack_from('<I', data, 60)
        if header + 24 > len(data) or data[header:header + 4] != b'PE\x00\x00':
            report.describe('Program type', 'MS-DOS program (old format)')
            return
        machine, section_count, built, _, _, optional_size, characteristics = struct.unpack_from(
            '<HHIIIHH', data, header + 4)
        optional = header + 24
        if optional + 96 > len(data):
            report.note('The program header is cut short', 'The file is damaged or incomplete.')
            return
        magic, = struct.unpack_from('<H', data, optional)
        wide = magic == 0x20b
        subsystem, = struct.unpack_from('<H', data, optional + 68)
        directories = optional + (112 if wide else 96)
        directory_count = 0
        if directories <= len(data):
            directory_count = min(struct.unpack_from('<I', data, directories - 4)[0], 16)

        def directory(index):
            return self._directory_entry(data, directories, directory_count, index)

        sections = self._sections(data, optional + optional_size, section_count)
        bits = self.MACHINES.get(machine, 'unknown processor')
        if subsystem == 1:
            what = 'Windows driver'
        elif characteristics & 0x2000:
            what = 'Windows library (DLL)'
        else:
            what = 'Windows program'
        managed = directory(14)[0] != 0
        report.describe('Program type', f'{bits} {what}' + (', made with .NET' if managed else ''))
        if 631152000 < built < datetime.now(timezone.utc).timestamp() + 86400:
            report.describe('Build date in the file',
                            datetime.fromtimestamp(built, timezone.utc).strftime('%d %b %Y')
                            + ' (can be forged)')
        for key, label in self.VERSION_FIELDS:
            report.describe(label, self._version_text(data, key))
        report.describe('Sections', ', '.join(section.name or '(unnamed)' for section in sections[:16]))

        signature_offset, signature_size = directory(4)
        if signature_size:
            report.describe('Digital signature', 'Present (CipherShare does not verify it; check it in '
                                                 'the file\'s Properties window)')
        else:
            report.describe('Digital signature', 'None inside the file')
            report.note('No digital signature inside the file',
                        'Nothing in the file itself proves who made it. Many honest small programs are '
                        'unsigned (and parts of Windows are signed separately), but so is most malware.')
        self._packing(data, sections, report)
        self._abilities(data, sections, directory(1), wide, managed, report)
        end = max((section.raw_pointer + section.raw_size for section in sections), default=0)
        extra = len(data) - end - (signature_size if signature_offset >= end else 0)
        if end and extra > 4096:
            report.note(f'Has {extra:,} bytes of extra data attached after the program',
                        'Installers keep their files there. Programs that carry a second, hidden program '
                        'do the same.')

    # ------------------------------------------------------------ parts
    @staticmethod
    def _directory_entry(data, table_start, count, index):
        """(address, size) of one entry in the program's table of data
        directories: entry 1 is the import list, 4 the signature, 14 the .NET
        header. (0, 0) when the program has no such entry."""
        if index >= count or table_start + index * 8 + 8 > len(data):
            return 0, 0
        return struct.unpack_from('<II', data, table_start + index * 8)

    def _sections(self, data, start, count) -> list:
        sections = []
        for index in range(min(count, self.MAX_SECTIONS)):
            offset = start + index * 40
            if offset + 40 > len(data):
                break
            name = data[offset:offset + 8].split(b'\x00', 1)[0].decode('latin-1')
            virtual_size, virtual_address, raw_size, raw_pointer = struct.unpack_from('<IIII', data, offset + 8)
            flags, = struct.unpack_from('<I', data, offset + 36)
            sections.append(Section(InspectionReport.clean(name, 16), virtual_size, virtual_address,
                                    raw_size, raw_pointer, flags))
        return sections

    @staticmethod
    def _offset(sections, address, size):
        """Where a memory address (RVA) sits in the file."""
        for section in sections:
            span = max(section.virtual_size, section.raw_size)
            if section.virtual_address <= address < section.virtual_address + span:
                offset = address - section.virtual_address + section.raw_pointer
                return offset if 0 <= offset < size else None
        return None

    @staticmethod
    def _text_at(data, offset, limit=128) -> str:
        if offset is None:
            return ''
        end = data.find(b'\x00', offset, offset + limit)
        return data[offset:end if end >= 0 else offset + limit].decode('latin-1')

    @staticmethod
    def _version_text(data, key) -> str:
        """A value from the program's version information."""
        marker = key.encode('utf-16-le') + b'\x00\x00'
        found = data.find(marker)
        if found < 6:
            return ''
        start = found - 6
        _, value_chars, value_type = struct.unpack_from('<HHH', data, start)
        if value_type != 1 or not 0 < value_chars <= 400:
            return ''
        value = start + ((6 + len(marker) + 3) & ~3)
        return data[value:value + value_chars * 2].decode('utf-16-le', 'replace').split('\x00', 1)[0]

    def _packing(self, data, sections, report):
        packers = sorted({self.PACKERS[section.name.lower()] for section in sections
                          if section.name.lower() in self.PACKERS})
        if packers:
            report.warn(f'Packed with {", ".join(packers)}',
                        'The real program is compressed inside and only unpacks itself when it runs, so '
                        'its contents cannot be read here. Packing is legal, and it is also the usual '
                        'way to hide malware from scanners.', Finding.BEHAVIOUR)
        # Code that is nearly random (high entropy) is compressed or encrypted.
        dense = []
        for section in sections[:self.MAX_MEASURED_SECTIONS]:
            if section.raw_size < 4096 or not section.flags & self.RUNNABLE:
                continue
            sample = data[section.raw_pointer:section.raw_pointer + min(section.raw_size, self.SAMPLE_BYTES)]
            if InspectionReport.entropy_of(sample) > 7.2:
                dense.append(section.name or '(unnamed)')
        if dense and not packers:
            report.warn('Its program code looks compressed or encrypted',
                        f'Code in {", ".join(dense[:4])} is nearly random, which means the real '
                        'instructions are hidden until the program runs.', Finding.BEHAVIOUR)
        rewritable = any(section.flags & self.WRITABLE and section.flags & self.RUNNABLE
                         for section in sections)
        if rewritable and not packers:
            report.note('Can rewrite its own code while running',
                        'A part of the program is both writable and runnable. Packed and self-changing '
                        'programs are built this way.', Finding.BEHAVIOUR)

    def _imports(self, data, sections, table, wide):
        """(library names, function names) the program asks Windows for."""
        libraries, functions = [], set()
        position = self._offset(sections, table[0], len(data)) if table[0] else None
        step, ordinal = (8, 1 << 63) if wide else (4, 1 << 31)
        while position is not None and position + 20 <= len(data) and len(libraries) < self.MAX_LIBRARIES:
            lookup, _, _, name, first = struct.unpack_from('<IIIII', data, position)
            if not (lookup or name or first):
                break
            library = self._text_at(data, self._offset(sections, name, len(data))).lower()
            if library:
                libraries.append(library)
            entry = self._offset(sections, lookup or first, len(data))
            while entry is not None and entry + step <= len(data) and len(functions) < self.MAX_FUNCTIONS:
                value, = struct.unpack_from('<Q' if wide else '<I', data, entry)
                if not value:
                    break
                if not value & ordinal:
                    named = self._offset(sections, value & 0x7fffffff, len(data))
                    if named is not None:
                        functions.add(self._text_at(data, named + 2).lower())
                entry += step
            position += 20
        functions.discard('')
        return libraries, functions

    def _abilities(self, data, sections, table, wide, managed, report):
        libraries, functions = self._imports(data, sections, table, wide)
        report.describe('Windows libraries it uses', ', '.join(libraries[:12])
                        + (f' and {len(libraries) - 12} more' if len(libraries) > 12 else ''))

        def asks_for(name):
            return name in functions or name + 'a' in functions or name + 'w' in functions

        for severity, needed, title, detail, names in self.ABILITIES:
            if sum(1 for name in names if asks_for(name)) >= needed:
                report.flag(severity, title, detail, Finding.BEHAVIOUR)
        if any(library in self.NETWORK_LIBRARIES for library in libraries):
            report.note('Can connect to the internet', '', Finding.BEHAVIOUR)
        if not managed and len(functions) <= 4:
            report.warn('Hides which Windows functions it uses',
                        'A normal program lists the functions it needs. This one lists almost none and '
                        'looks them up while running, so what it can do cannot be read from the file.',
                        Finding.BEHAVIOUR)
