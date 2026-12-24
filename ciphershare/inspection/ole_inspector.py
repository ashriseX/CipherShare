"""Reading an old-format Office file or a Windows installer without opening it."""
from .compound_file import CompoundFile
from .content_inspector import ContentInspector
from .document_summary import DocumentSummary
from .finding import Finding
from .inspection_report import InspectionReport
from .macro_signs import MacroSigns


class OleInspector(ContentInspector):
    """Old Word, Excel and PowerPoint files (.doc, .xls, .ppt), Outlook
    messages and installers share one container format. This lists what the
    container holds and reports macros and embedded objects."""

    FORMATS = (('worddocument', 'Word 97-2003 document'), ('workbook', 'Excel 97-2003 workbook'),
               ('book', 'Excel 95 workbook'), ('powerpoint document', 'PowerPoint 97-2003 presentation'),
               ('encryptedpackage', 'Password-protected Office document'))
    MACRO_STREAMS = ('_vba_project', '_vba_project_cur', 'macros', 'vba')

    def handles(self, kind) -> bool:
        return kind.key in ('ole', 'msi')

    def inspect(self, data: bytes, report: InspectionReport) -> None:
        try:
            container = CompoundFile(data)
        except (ValueError, IndexError, OverflowError):
            report.note('The inside of this file could not be listed',
                        'Its structure is damaged or unusual, so only a rough check was possible.')
            self._rough(data, report)
            return
        names = {name.lower() for name in container.names()}
        if report.kind.key == 'msi':
            report.describe('Format', 'Windows installer package')
        else:
            for stream, label in self.FORMATS:
                if stream in names:
                    report.describe('Format', label)
                    break
            else:
                if any(name.startswith('__substg1.0_') for name in names):
                    report.describe('Format', 'Outlook message')
        for label, value in DocumentSummary.read(container.read('\x05SummaryInformation', 64 * 1024)):
            report.describe(label, value)
        if report.kind.key == 'msi':
            return
        if names.intersection(self.MACRO_STREAMS):
            report.warn('Contains macros (program code inside the document)',
                        'Macros run when you press "Enable Content". Leave them off unless you trust the '
                        'sender and expected a document with macros.', Finding.BEHAVIOUR)
            MacroSigns.report(data, report, Finding.BEHAVIOUR)
        self._objects(names, report)

    @staticmethod
    def _objects(names, report):
        if 'equation native' in names:
            report.warn('Contains an Equation Editor object',
                        'Equation Editor is an old Office part with well-known weaknesses that booby-'
                        'trapped documents use. Keep Office updated and do not enable editing.',
                        Finding.BEHAVIOUR)
        if '\x01ole10native' in names:
            report.warn('Has another file packaged inside it',
                        'A packaged object can be any file, including a program, and runs when it is '
                        'double-clicked in the document.', Finding.BEHAVIOUR)
        if 'encryptedpackage' in names:
            report.note('Password-protected',
                        'The document is encrypted, so its content could not be checked.')

    def _rough(self, data, report):
        """Without a readable directory, look for the stream names in the raw bytes."""
        lowered = data.lower()
        names = {name for name in ('_vba_project', 'equation native', '\x01ole10native', 'encryptedpackage')
                 if name.encode('utf-16-le') in lowered}
        if '_vba_project' in names:
            report.warn('Contains macros (program code inside the document)', '', Finding.BEHAVIOUR)
            MacroSigns.report(data, report, Finding.BEHAVIOUR)
        self._objects(names, report)
