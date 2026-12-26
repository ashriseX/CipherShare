"""Looking inside an archive without unpacking it."""
import re

from .content_inspector import ContentInspector
from .file_kinds import FileKinds
from .file_name_inspector import FileNameInspector
from .file_type_detector import FileTypeDetector
from .finding import Finding
from .inspection_report import InspectionReport
from .zip_directory import ZipDirectory


class ArchiveInspector(ContentInspector):
    """Lists what a ZIP archive holds and warns about programs, disguised
    names, locked entries and archives built to overflow a disk."""

    LISTED = ('zip', 'jar', 'apk', 'epub', 'odf')
    DISK_IMAGES = ('iso',)
    OUTSIDE = re.compile(r'(^|[\\/])\.\.([\\/]|$)|^[\\/]|^[A-Za-z]:')
    BOMB_BYTES = 1024 ** 3
    BOMB_RATIO = 200

    def __init__(self):
        self._names = FileNameInspector()

    def handles(self, kind) -> bool:
        return kind.category == 'archive' or kind.key in self.LISTED

    def inspect(self, data: bytes, report: InspectionReport) -> None:
        if report.kind.key not in self.LISTED:
            self._closed(report)
            return
        directory = ZipDirectory(data)
        if not directory.readable:
            report.note('The list of files inside could not be read',
                        'The archive is damaged, cut short or built in an unusual way.')
            return
        files = [entry for entry in directory.entries if not entry.is_folder]
        unpacked = sum(entry.unpacked_bytes for entry in files)
        packed = sum(entry.packed_bytes for entry in files)
        report.describe('Files inside', f'{len(files):,}' + (' or more' if directory.truncated else ''))
        report.describe('Size when unpacked', self._size(unpacked))
        report.describe('First files', ', '.join(entry.name for entry in files[:8]))

        outside = [entry.name for entry in files if self.OUTSIDE.search(entry.name)]
        if outside:
            report.danger('Would write files outside the folder it is unpacked into',
                          f'For example "{outside[0]}". Entries like this are made to overwrite files '
                          'elsewhere on the computer when the archive is unpacked.', Finding.BEHAVIOUR)
        disguised = [entry.name for entry in files if self._names.disguise(entry.name)]
        if disguised:
            report.danger('Contains a program with a disguised name',
                          f'"{disguised[0]}" is named to look like a document but runs when opened.')
        runnable = [entry.name for entry in files
                    if FileKinds.extension_runs_code(FileTypeDetector.extension(entry.name))]
        if runnable and report.kind.key == 'zip':
            report.warn(f'Contains {len(runnable)} program(s), script(s) or shortcut(s)',
                        f'{", ".join(runnable[:5])}. Unpacking is harmless; opening one of these runs it. '
                        'Scan each one here before opening it.')
        locked = sum(1 for entry in files if entry.encrypted)
        if locked:
            report.warn('Password-protected: the files inside cannot be checked',
                        f'{locked} of {len(files)} entries are encrypted. Neither CipherShare nor an '
                        'antivirus can look inside until they are unpacked with the password. Sending '
                        'malware in a password-protected archive is a common way past scanners.')
        if unpacked > self.BOMB_BYTES or (packed and unpacked / max(packed, 1) > self.BOMB_RATIO
                                          and unpacked > 100 * 1024 * 1024):
            report.danger('Expands to an enormous size when unpacked',
                          f'{self._size(len(data))} becomes {self._size(unpacked)}. Archives like this '
                          '("decompression bombs") are made to fill a disk or freeze a scanner.',
                          Finding.BEHAVIOUR)
        nested = [entry.name for entry in files if self._is_archive_name(entry.name)]
        if nested:
            report.note(f'Contains {len(nested)} more archive(s) inside',
                        f'{", ".join(nested[:4])}. What is in them is not listed here.')
        if directory.truncated:
            report.note(f'Only the first {ZipDirectory.MAX_ENTRIES:,} entries were checked')

    @staticmethod
    def _is_archive_name(name: str) -> bool:
        """Whether a file name ends like an archive (.zip, .rar, ...)."""
        for kind in FileKinds.for_extension(FileTypeDetector.extension(name)):
            if kind.category == 'archive':
                return True
        return False

    @staticmethod
    def _closed(report):
        if report.kind.key in ArchiveInspector.DISK_IMAGES:
            report.warn('Disk image: Windows opens it like a drive',
                        'Programs started from inside a disk image can skip the warning Windows normally '
                        'shows for downloaded files, which is why attackers send them.', Finding.BEHAVIOUR)
        report.note('CipherShare cannot list what is inside this kind of archive',
                    'Unpack it without opening anything, then scan the unpacked files here one by one.')

    @staticmethod
    def _size(count: int) -> str:
        for unit in ('bytes', 'KB', 'MB', 'GB', 'TB'):
            if count < 1024 or unit == 'TB':
                return f'{count:,} bytes' if unit == 'bytes' else f'{count:.1f} {unit}'
            count /= 1024
