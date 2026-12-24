"""Reading a script without running it."""
from .content_inspector import ContentInspector
from .finding import Finding
from .inspection_report import InspectionReport
from .script_signs import ScriptSigns
from .severity import Severity
from .text_sample import TextSample
from .web_addresses import WebAddresses


class ScriptInspector(ContentInspector):
    """Scripts are plain text, so what they will do can be read straight from
    them. Text files get the same reading, because a script is often sent with
    a harmless-looking name."""

    def handles(self, kind) -> bool:
        return kind.category == 'script' or kind.key == 'text'

    def inspect(self, data: bytes, report: InspectionReport) -> None:
        text = TextSample.read(data)
        if text is None:
            report.note('Not readable as text', 'A script should be plain text; this content is not.')
            return
        signs = ScriptSigns.find(text)
        if report.kind.category != 'script':
            serious = [title for severity, title, _ in signs if severity == Severity.DANGER]
            if serious:
                report.note('This text contains script commands',
                            f'For example: {serious[0].lower()}. As a text file it does not run when '
                            'opened, but do not paste it into a command window or rename it.')
            return
        addresses = WebAddresses().scan(text)
        report.describe('Lines', f'{text.count(chr(10)) + 1:,}')
        if addresses:
            report.describe('Web addresses in it', addresses.summary())
        for severity, title, detail in signs:
            report.flag(severity, title, detail, Finding.BEHAVIOUR)
        addresses.report_numeric(report, 'The script')
        if len(data) > TextSample.LIMIT:
            report.note('Only the first part of this script was read',
                        f'It is larger than {TextSample.LIMIT // (1024 * 1024)} MB.')
