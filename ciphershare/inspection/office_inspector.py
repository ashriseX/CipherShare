"""Reading a Word, Excel or PowerPoint file without opening it."""
import re

from .content_inspector import ContentInspector
from .finding import Finding
from .inspection_report import InspectionReport
from .macro_signs import MacroSigns
from .web_addresses import WebAddresses
from .zip_directory import ZipDirectory


class OfficeInspector(ContentInspector):
    """Modern Office files are ZIP archives of XML parts. This reads the parts
    that matter: macros, links to outside content, embedded objects and the
    details about who made the file."""

    KINDS = ('word', 'excel', 'powerpoint')
    ATTRIBUTE = re.compile(r'\b(Type|Target|TargetMode)\s*=\s*"([^"]{0,1000})"', re.IGNORECASE)
    DETAILS = (('docProps/core.xml', (('dc:title', 'Title'), ('dc:creator', 'Author'),
                                      ('cp:lastModifiedBy', 'Last saved by'), ('dcterms:created', 'Created'),
                                      ('dcterms:modified', 'Last changed'))),
               ('docProps/app.xml', (('Application', 'Made with'), ('Company', 'Company'),
                                     ('Template', 'Template'))))
    MAX_RELATION_FILES = 60
    MAX_RELATIONS = 3000            # per file

    def handles(self, kind) -> bool:
        return kind.key in self.KINDS

    def inspect(self, data: bytes, report: InspectionReport) -> None:
        directory = ZipDirectory(data)
        if not directory.readable:
            report.note('The parts of this document could not be listed', 'The file is damaged or unusual.')
            return
        names = directory.names()
        for part, fields in self.DETAILS:
            text = directory.read(part, 64 * 1024).decode('utf-8', 'replace')
            for tag, label in fields:
                match = re.search(rf'<{tag}\b[^>]{{0,200}}>([^<]{{0,400}})</{tag}>', text)
                if match:
                    value = self._unescape(match.group(1))
                    report.describe(label, report.when(value) if tag.startswith('dcterms:') else value)
        self._macros(directory, names, report)
        self._outside_links(directory, names, report)
        embedded = [name for name in names if '/embeddings/' in name]
        if embedded:
            report.warn(f'Has {len(embedded)} object(s) embedded inside it',
                        f'{", ".join(name.rsplit("/", 1)[-1] for name in embedded[:4])}. Double-clicking '
                        'an embedded object opens or runs it, whatever it is.', Finding.BEHAVIOUR)
        if any('/activeX/' in name for name in names):
            report.note('Uses ActiveX controls', 'Older interactive parts that Office asks before running.',
                        Finding.BEHAVIOUR)
        if any(entry.encrypted for entry in directory.entries):
            report.note('Some parts are encrypted and could not be read')
        body = directory.read('word/document.xml', 2 * 1024 * 1024)
        if b'DDEAUTO' in body or re.search(rb'>\s*DDE\s', body):
            report.warn('Asks Word to run a command through a data link (DDE)',
                        'Word shows a prompt first. Answer No unless you know why the document needs it.',
                        Finding.BEHAVIOUR)

    @staticmethod
    def _unescape(text: str) -> str:
        for entity, character in (('&lt;', '<'), ('&gt;', '>'), ('&quot;', '"'), ('&apos;', "'"), ('&amp;', '&')):
            text = text.replace(entity, character)
        return text

    def _macros(self, directory, names, report):
        projects = [name for name in names if name.lower().endswith('vbaproject.bin')]
        if not projects:
            return
        report.warn('Contains macros (program code inside the document)',
                    'Macros run when you press "Enable Content". Leave them off unless you trust the '
                    'sender and expected a document with macros.', Finding.BEHAVIOUR)
        MacroSigns.report(directory.read(projects[0], 4 * 1024 * 1024), report, Finding.BEHAVIOUR)

    def _outside_links(self, directory, names, report):
        links, loaded = WebAddresses(), []
        relation_files = [name for name in names if name.endswith('.rels')][:self.MAX_RELATION_FILES]
        for name in relation_files:
            text = directory.read(name, 256 * 1024).decode('utf-8', 'replace')
            for relation in text.split('<')[:self.MAX_RELATIONS]:
                if not relation.startswith('Relationship') or 'xternal' not in relation:
                    continue
                fields = {key.lower(): value for key, value in self.ATTRIBUTE.findall(relation[:2400])}
                if fields.get('targetmode', '').lower() != 'external':
                    continue
                kind = fields.get('type', '').rsplit('/', 1)[-1].lower()
                target = self._unescape(fields.get('target', ''))
                if kind == 'hyperlink':
                    links.add(target)
                else:
                    loaded.append((kind, target))
        if links.count:
            report.describe('Web links', f'{links.count} ({links.summary()})' if links else links.count)
            links.report_numeric(report, 'A link in this document')
        for kind, target in loaded[:6]:
            shown = InspectionReport.clean(target, 160)
            if kind in ('attachedtemplate', 'oleobject', 'frame', 'subdocument', 'externallinkpath'):
                report.danger('Loads outside content by itself when opened',
                              f'The document pulls in a {kind} from "{shown}" as soon as it is opened. '
                              'Fetching a template or object from elsewhere is a known way to bring in '
                              'macros and exploits that are not in the file itself.', Finding.BEHAVIOUR)
            else:
                report.note('Loads a picture or other part from the internet',
                            f'"{shown}". The other side can see when and where the document was opened.',
                            Finding.BEHAVIOUR)
