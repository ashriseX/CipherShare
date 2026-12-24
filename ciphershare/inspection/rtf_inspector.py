"""Reading a Rich Text document without opening it."""
import re

from .content_inspector import ContentInspector
from .finding import Finding
from .inspection_report import InspectionReport


class RtfInspector(ContentInspector):
    """Rich Text files cannot hold macros, but they can carry embedded
    objects, which is how most booby-trapped .rtf files work."""

    OBJECT = re.compile(rb'\\obj(?:data|emb|ocx|autlink|link)\b')
    EQUATION = b'4571756174696f6e'              # "Equation" written as hexadecimal digits
    CONTAINER = b'd0cf11e0'                     # start of an embedded Office container

    def handles(self, kind) -> bool:
        return kind.key == 'rtf'

    def inspect(self, data: bytes, report: InspectionReport) -> None:
        lowered = data.lower()
        objects = len(self.OBJECT.findall(lowered))
        squeezed = lowered[:8 * 1024 * 1024].translate(None, b' \t\r\n{}') if objects else b''
        if self.EQUATION in squeezed:
            report.danger('Contains an Equation Editor object',
                          'Equation Editor is an old Office part with well-known weaknesses. A Rich Text '
                          'file that carries one is almost always an attack. Do not open it in Word.',
                          Finding.BEHAVIOUR)
        elif objects:
            report.warn(f'Has {objects} object(s) embedded inside it',
                        'An embedded object can be another document or a program. Open the file in '
                        'WordPad or a viewer instead of Word if you must read it.', Finding.BEHAVIOUR)
        if objects and b'\\objupdate' in lowered:
            report.warn('Its embedded object loads by itself when the file is opened', '', Finding.BEHAVIOUR)
        if re.search(rb'\\\*\\template\s+(?:https?|\\\\\\\\)', lowered):
            report.danger('Loads a template from elsewhere when opened',
                          'Fetching a template from another computer is a known way to bring in macros '
                          'that are not in the file itself.', Finding.BEHAVIOUR)
        if objects and self.CONTAINER in squeezed:
            report.note('The embedded object is an Office document')
