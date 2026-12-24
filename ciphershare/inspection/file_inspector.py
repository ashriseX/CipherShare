"""Inspecting a received file before it is opened."""
import hashlib

from .archive_inspector import ArchiveInspector
from .executable_inspector import ExecutableInspector
from .file_kinds import FileKinds
from .file_name_inspector import FileNameInspector
from .file_type_detector import FileTypeDetector
from .finding import Finding
from .html_inspector import HtmlInspector
from .image_inspector import ImageInspector
from .inspection_report import InspectionReport
from .office_inspector import OfficeInspector
from .ole_inspector import OleInspector
from .package_inspector import PackageInspector
from .pdf_inspector import PdfInspector
from .rtf_inspector import RtfInspector
from .script_inspector import ScriptInspector
from .shortcut_inspector import ShortcutInspector


class FileInspector:
    """Works out what a file really is, reads the details stored inside it and
    lists what it can do when opened. The file is only ever read: it is never
    opened, unpacked to disk or run."""

    OPENS_AS = {
        'program': 'Opening it starts it as a program on this computer.',
        'script': 'Opening it carries out the commands written in it.',
        'shortcut': 'Opening it runs whatever it points to.',
        'document': 'It opens in a document program. Documents can carry active parts such as scripts, '
                    'macros or attachments; any that were found are listed below.',
        'archive': 'Opening it shows the files packed inside. Nothing runs until one of those files is '
                   'opened.',
        'image': 'It is displayed as a picture. Pictures do not run.',
        'media': 'It is played as sound or video. It does not run.',
        'web': 'It opens in your web browser, which runs any scripts it contains.',
        'text': 'It is displayed as text. Text does not run.',
        'package': 'It is opened in CipherShare.',
        'other': 'Windows has no program that opens this kind of file by itself.',
    }
    RUNS = {
        'program': ('This is a program: opening it runs it',
                    'A program can do anything you can do on this computer: read your files, install '
                    'things, go online. Open it only if you were expecting it from someone you trust. '
                    'No check can prove that a program is safe.'),
        'script': ('This is a script: opening it runs its commands',
                   'Double-clicking a script carries out every command in it. To only read it, open it '
                   'in Notepad instead (right-click, Edit).'),
        'shortcut': ('This is a shortcut: opening it runs whatever it points to',
                     'Windows hides the ending of shortcut files and lets them show any icon, so a '
                     'shortcut can pass for a document.'),
    }
    OTHER_SYSTEMS = {'elf': 'Linux', 'macho': 'macOS', 'apk': 'Android', 'dex': 'Android'}
    # SHA-256 of the 68 characters of the standard antivirus test file
    TEST_FILE_SHA256 = '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f'
    # where a hidden Windows program is a serious sign, and where it is ordinary
    HIDING_PLACES = ('image', 'media', 'document', 'web', 'text')
    ORDINARY_CARRIERS = ('pe', 'msi', 'zip', 'jar', 'apk', 'word', 'excel', 'powerpoint', 'epub', 'odf')
    MAX_CANDIDATES = 50000

    def __init__(self, inspectors=None):
        self.detector = FileTypeDetector()
        self.names = FileNameInspector()
        self.inspectors = list(inspectors) if inspectors is not None else [
            ExecutableInspector(), PdfInspector(), OfficeInspector(), OleInspector(), RtfInspector(),
            ArchiveInspector(), ScriptInspector(), HtmlInspector(), ImageInspector(), ShortcutInspector(),
            PackageInspector()]

    def inspect(self, name: str, data: bytes) -> InspectionReport:
        name = str(name)[:260]
        kind = self.detector.detect(data, name)
        report = InspectionReport(name, data, kind)
        report.opens_as = self.OPENS_AS[kind.category]
        self.names.inspect(name, kind, report)
        self._what_opening_does(name, kind, report)
        for inspector in self.inspectors:
            if inspector.handles(kind):
                try:
                    inspector.inspect(data, report)
                except Exception:       # a damaged or deliberately broken file must not stop the report
                    report.note('Part of this file could not be read',
                                'Its structure is damaged or unusual. Treat a file that does not read '
                                'cleanly with extra care.')
        self._general_checks(data, kind, report)
        return report

    def _what_opening_does(self, name, kind, report):
        ending = FileTypeDetector.extension(name)
        if kind.key in self.OTHER_SYSTEMS:
            system = self.OTHER_SYSTEMS[kind.key]
            report.opens_as = f'It is a program for {system}. It does not run on Windows.'
            report.warn(f'This is a program for {system}',
                        f'It will not start on Windows, but it runs if it is passed on to a {system} '
                        'device.', Finding.BEHAVIOUR)
        elif kind.runs_code:
            title, detail = self.RUNS[kind.category]
            report.warn(title, detail, Finding.BEHAVIOUR)
        elif FileKinds.extension_runs_code(ending):
            report.warn(f'Its name ends in "{ending}", which Windows treats as something to run',
                        f'The content is a {kind.label}, so it may simply fail to start. A name like this '
                        'on a file that is not a program is still odd.', Finding.NAME)
        if kind.key == 'cshare':
            report.opens_as = ('It is opened in CipherShare. What is inside stays encrypted until you '
                               'decrypt it.')

    def _general_checks(self, data, kind, report):
        if kind.key == 'empty':
            report.note('The file is empty', 'There is nothing in it to check.')
            return
        if hashlib.sha256(data[:68]).hexdigest() == self.TEST_FILE_SHA256:
            report.danger('This is the standard antivirus test file (EICAR)',
                          'It is harmless by design: a short text that every antivirus agrees to report '
                          'as if it were a virus, so that protection can be tested. Seeing this warning '
                          'means the check is working.')
        if kind.key not in self.ORDINARY_CARRIERS and self._hidden_program(data):
            if kind.category in self.HIDING_PLACES:
                report.danger(f'A Windows program is hidden inside this {kind.label}',
                              'The file contains a complete program that a viewer would never show. '
                              'This is a way to smuggle a program past filters, for another file to '
                              'pull out and run later.')
            elif kind.category == 'archive':
                report.note('Contains a Windows program')
            else:
                report.warn('Contains a Windows program',
                            'A complete program sits inside this file. Something else could pull it out '
                            'and run it.')
        if kind.key == 'binary':
            if report.entropy > 7.5 and len(data) >= 1024:
                report.note('Looks encrypted or compressed',
                            'Nothing readable was found inside, so there was nothing to check. If you '
                            'were not expecting an encrypted file, ask the sender what it is.')
            else:
                report.note('Unrecognised kind of file',
                            'CipherShare does not know this format, so only general checks were made.')

    def _hidden_program(self, data: bytes) -> bool:
        """Whether a Windows program starts somewhere after the first byte."""
        position = data.find(b'MZ', 1)
        for _ in range(self.MAX_CANDIDATES):
            if position < 0:
                return False
            if FileTypeDetector.is_windows_program(data, position):
                return True
            position = data.find(b'MZ', position + 1)
        return False
