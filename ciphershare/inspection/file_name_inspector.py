"""Checking a file name for tricks."""
import re

from .file_kind import FileKind
from .file_kinds import FileKinds
from .file_type_detector import FileTypeDetector
from .finding import Finding
from .inspection_report import InspectionReport


class FileNameInspector:
    """Looks for the ways a name is made to look harmless: a second, fake
    extension, hidden characters, padding, and a name that does not match the
    content."""

    # harmless-looking endings used as bait in front of the real one
    DECOYS = frozenset(('.pdf', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx', '.txt', '.rtf', '.csv',
                        '.jpg', '.jpeg', '.png', '.gif', '.bmp', '.mp3', '.mp4', '.avi', '.mov', '.wav',
                        '.zip', '.htm', '.html'))
    REVERSING = re.compile('[\u202a-\u202e\u2066-\u2069]')
    INVISIBLE = re.compile('[\u200b-\u200f\ufeff]')
    PADDING = re.compile(r'[ \u00a0_]{6,}\.[A-Za-z0-9]{1,8}$')
    QUIET = ('text', 'web')         # categories where a different name is ordinary

    def disguise(self, name: str):
        """A sentence describing the trick when ``name`` pretends to be another
        kind of file, else None."""
        clean = str(name).rstrip(' .')
        extension = FileTypeDetector.extension(clean)
        if not FileKinds.extension_runs_code(extension):
            return None
        stem = clean[:len(clean) - len(extension)]
        bait = FileTypeDetector.extension(stem)
        if bait in self.DECOYS:
            return (f'The name ends in "{bait}{extension}". Windows usually hides the last part, so it '
                    f'looks like a "{bait}" file, but "{extension}" is what Windows acts on.')
        if self.PADDING.search(clean):
            return (f'The name has a long gap before "{extension}", which pushes the real ending out of '
                    'sight.')
        return None

    def inspect(self, name: str, kind: FileKind, report: InspectionReport) -> None:
        extension = FileTypeDetector.extension(name)
        report.describe('Name ending', extension or 'none')
        if self.REVERSING.search(name):
            report.danger('The name contains a hidden character that reverses part of it',
                          'A reversing character makes a name such as "…exe.pdf" appear when the file '
                          f'really ends in something else. The real ending is "{extension or "unknown"}".',
                          Finding.NAME)
        elif self.INVISIBLE.search(name):
            report.warn('The name contains invisible characters',
                        'They are sometimes used to make two different names look the same.', Finding.NAME)
        trick = self.disguise(name)
        if trick:
            report.danger('The name is disguised to hide that the file runs', trick, Finding.NAME)
        self._compare(extension, kind, report)

    def _compare(self, extension: str, kind: FileKind, report: InspectionReport) -> None:
        """Does the content match what the name says?"""
        claimed = FileKinds.for_extension(extension)
        if not claimed or kind in claimed or kind.key == 'empty':
            return
        says = claimed[0].label
        if kind.runs_code:
            if not any(other.runs_code for other in claimed):
                report.danger(f'Disguised: named like a {says}, but it is really a {kind.label}',
                              'The content does not match the name. Files are disguised like this to get '
                              'past filters and past the person receiving them. Do not rename or run it.',
                              Finding.NAME)
            return
        if kind.key == 'binary':
            report.note(f'The content does not look like a {says}',
                        'It may be damaged, encrypted, or not what its name says.', Finding.NAME)
            return
        if kind.category in self.QUIET and any(other.category in self.QUIET for other in claimed):
            return
        report.note(f'Named like a {says}, but the content is a {kind.label}',
                    'A wrong ending is often an honest mistake, but check that this is what you expected.',
                    Finding.NAME)
