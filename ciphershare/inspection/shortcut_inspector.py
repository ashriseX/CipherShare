"""Reading a shortcut without following it."""
import re
import struct

from .content_inspector import ContentInspector
from .file_kinds import FileKinds
from .file_type_detector import FileTypeDetector
from .finding import Finding
from .inspection_report import InspectionReport
from .script_signs import ScriptSigns
from .severity import Severity
from .text_sample import TextSample


class ShortcutInspector(ContentInspector):
    """A shortcut holds a command. Windows hides the ".lnk" ending and lets the
    shortcut show any icon, so a shortcut can look exactly like a document
    while it starts a command window."""

    # Windows tools that carry out whatever commands they are handed
    COMMAND_RUNNERS = ('cmd', 'powershell', 'pwsh', 'mshta', 'wscript', 'cscript', 'rundll32', 'regsvr32',
                       'certutil', 'bitsadmin', 'msiexec', 'conhost', 'forfiles', 'wmic', 'curl', 'ftp')
    HAS_ID_LIST, HAS_LINK_INFO, HAS_NAME, HAS_RELATIVE_PATH = 0x01, 0x02, 0x04, 0x08
    HAS_FOLDER, HAS_ARGUMENTS, HAS_ICON, IS_UNICODE = 0x10, 0x20, 0x40, 0x80
    MINIMISED = 7
    LONG_COMMAND = 260

    def handles(self, kind) -> bool:
        return kind.key in ('lnk', 'url')

    def inspect(self, data: bytes, report: InspectionReport) -> None:
        if report.kind.key == 'url':
            self._internet_shortcut(data, report)
            return
        try:
            target, fields, window = self._read(data)
        except (struct.error, IndexError):
            report.warn('This shortcut could not be read fully',
                        'Its structure is damaged or unusual, so where it points is unknown.')
            return
        target = target or fields.get('relative', '')
        arguments = fields.get('arguments', '')
        report.describe('Runs', target or '(not stated in the readable part)')
        report.describe('With the commands', arguments)
        report.describe('Starts in', fields.get('folder', ''))
        report.describe('Icon taken from', fields.get('icon', ''))
        report.describe('Comment', fields.get('name', ''))
        if window == self.MINIMISED:
            report.describe('Window', 'Starts minimised, out of the way')

        program = re.split(r'[\\/]', target.lower())[-1].removesuffix('.exe')
        if program == '%comspec%':              # the Windows variable that stands for cmd.exe
            program = 'cmd'
        runner = program in self.COMMAND_RUNNERS
        if not target:
            # Some shortcuts name their target only in the part Windows Explorer reads.
            lowered = data.lower()
            for name in self.COMMAND_RUNNERS:
                tool = name + '.exe'
                if tool.encode('ascii') in lowered or tool.encode('utf-16-le') in lowered:
                    runner, program = True, name
                    break
        signs = ScriptSigns.find(arguments) if arguments else []
        serious = [title for severity, title, _ in signs if severity != Severity.NOTE]
        if runner and (serious or len(arguments) > self.LONG_COMMAND or window == self.MINIMISED):
            report.danger('This shortcut runs hidden commands instead of opening a file',
                          f'It starts {program or "a command tool"} and hands it a command'
                          + (f' that {serious[0][0].lower() + serious[0][1:]}' if serious else '')
                          + '. A shortcut to a real document or folder never does this.', Finding.BEHAVIOUR)
        elif runner:
            report.warn(f'This shortcut starts a command tool ({program or "command window"})',
                        'It runs the commands shown above as soon as it is opened.', Finding.BEHAVIOUR)
        elif FileKinds.extension_runs_code(FileTypeDetector.extension(target)):
            report.note('This shortcut starts a program', '', Finding.BEHAVIOUR)
        for severity, title, detail in signs:
            if not runner or severity != Severity.NOTE:
                report.flag(severity, title, detail, Finding.BEHAVIOUR)
        icon = fields.get('icon', '').lower()
        if runner and icon and FileTypeDetector.extension(icon) not in ('.exe', '.ico', ''):
            report.note('Its icon is borrowed from somewhere else',
                        'The shortcut shows an icon that has nothing to do with the tool it starts.',
                        Finding.NAME)

    # ------------------------------------------------------------ .lnk
    def _read(self, data: bytes):
        """(target path, text fields, window setting) of a .lnk file."""
        flags, = struct.unpack_from('<I', data, 20)
        window, = struct.unpack_from('<I', data, 60)
        position, target = 76, ''
        if flags & self.HAS_ID_LIST:
            position += 2 + struct.unpack_from('<H', data, position)[0]
        if flags & self.HAS_LINK_INFO:
            size, header = struct.unpack_from('<II', data, position)
            local, = struct.unpack_from('<I', data, position + 16)
            if local and local < size:
                end = data.find(b'\x00', position + local, position + size)
                target = data[position + local:end if end > 0 else position + size].decode('cp1252', 'replace')
            if header >= 36:                                   # a Unicode copy of the path follows
                wide, = struct.unpack_from('<I', data, position + 28)
                if wide and wide < size:
                    text = data[position + wide:position + size].decode('utf-16-le', 'replace')
                    target = text.split('\x00', 1)[0] or target
            position += size
        fields = {}
        for flag, key in ((self.HAS_NAME, 'name'), (self.HAS_RELATIVE_PATH, 'relative'),
                          (self.HAS_FOLDER, 'folder'), (self.HAS_ARGUMENTS, 'arguments'),
                          (self.HAS_ICON, 'icon')):
            if not flags & flag:
                continue
            count, = struct.unpack_from('<H', data, position)
            width = 2 if flags & self.IS_UNICODE else 1
            raw = data[position + 2:position + 2 + count * width]
            fields[key] = raw.decode('utf-16-le' if width == 2 else 'cp1252', 'replace')
            position += 2 + count * width
        return target or self._named_by_variable(data, position), fields, window

    @staticmethod
    def _named_by_variable(data: bytes, position: int) -> str:
        """A target written with a Windows variable, such as %windir%\\notepad.exe.
        It is kept in one of the extra blocks at the end of the shortcut."""
        for _ in range(24):
            if position + 8 > len(data):
                break
            size, signature = struct.unpack_from('<II', data, position)
            if size < 8:
                break
            if signature == 0xA0000001 and size >= 788:
                wide = data[position + 268:position + 788].decode('utf-16-le', 'replace').split('\x00', 1)[0]
                return wide or data[position + 8:position + 268].split(b'\x00', 1)[0].decode('cp1252', 'replace')
            position += size
        return ''

    # ------------------------------------------------------------ .url
    @staticmethod
    def _internet_shortcut(data: bytes, report: InspectionReport) -> None:
        text = TextSample.read(data, 65536) or ''
        match = re.search(r'^\s*url\s*=\s*(\S.{0,600})$', text, re.IGNORECASE | re.MULTILINE)
        address = match.group(1).strip() if match else ''
        report.describe('Opens', address or '(no address found)')
        lowered = address.lower()
        if lowered.startswith(('file:', '\\\\', 'javascript:', 'vbscript:', 'ms-', 'search-ms:', 'mhtml:')):
            report.danger('This internet shortcut does not open a normal web page',
                          'It points at a file, a network share or a script instead of a website. Opening '
                          'it can run a file from another computer or hand your Windows sign-in to it.',
                          Finding.BEHAVIOUR)
        elif address:
            report.note('Opens a web address in your browser',
                        'Check that the address is the site you expect before signing in to anything.',
                        Finding.BEHAVIOUR)
        if re.search(r'^\s*iconfile\s*=\s*(?:\\\\|https?:)', text, re.IGNORECASE | re.MULTILINE):
            report.warn('Fetches its icon from another computer',
                        'Just showing the shortcut in a folder makes Windows contact that computer.',
                        Finding.BEHAVIOUR)
