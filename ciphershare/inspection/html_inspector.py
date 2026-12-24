"""Reading a web page or SVG picture without opening it."""
import re

from .content_inspector import ContentInspector
from .finding import Finding
from .inspection_report import InspectionReport
from .script_signs import ScriptSigns
from .text_sample import TextSample
from .web_addresses import WebAddresses


class HtmlInspector(ContentInspector):
    """A web page sent as a file opens in the browser and runs its scripts
    there. This looks for the usual tricks: fake sign-in forms, a file built
    and downloaded by the page itself, and instant redirects."""

    SCRIPT = re.compile(r'<script\b')
    FORM = re.compile(r'<form\b[^>]{0,600}', re.IGNORECASE)
    FORM_TARGET = re.compile(r'\baction\s*=\s*["\']?([^"\'\s>]{1,400})', re.IGNORECASE)
    MAX_FORMS = 50
    LONG_ENCODED_RUN = 2000
    PASSWORD = re.compile(r'type\s*=\s*["\']?password')
    REDIRECT = re.compile(r'http-equiv\s*=\s*["\']?refresh|(?:window|document|top|self)\.location'
                          r'(?:\.href)?\s*=|location\.replace\s*\(')
    BUILDS_FILE = re.compile(r'new\s+blob\s*\(|createobjecturl|mssave(?:oropen)?blob')
    SAVES_FILE = re.compile(r'\.download\s*=|\bdownload\s*=\s*["\']|mssave(?:oropen)?blob|\.click\s*\(')
    DECODES = re.compile(r'\batob\s*\(|fromcharcode|\bunescape\s*\(|decodeuricomponent\s*\(')
    SCRAMBLED = re.compile(r'\beval\s*\(|document\.write\s*\(\s*(?:unescape|atob|decodeuricomponent)')
    EVENT = re.compile(r'\bon(?:load|error|click|mouseover|begin)\s*=')

    def handles(self, kind) -> bool:
        return kind.key in ('html', 'svg', 'hta')

    def inspect(self, data: bytes, report: InspectionReport) -> None:
        text = TextSample.read(data)
        if text is None:
            return
        lowered = text.lower()
        scripts = len(self.SCRIPT.findall(lowered))
        addresses = WebAddresses().scan(text)
        if addresses:
            report.describe('Sites it refers to', addresses.summary())
        if report.kind.key == 'svg':
            if scripts or self.EVENT.search(lowered) or '<foreignobject' in lowered:
                report.warn('This picture contains a script',
                            'An SVG picture is text, and this one carries script that runs when it is '
                            'opened in a browser. A real picture has no need for it.', Finding.BEHAVIOUR)
            return
        if scripts:
            report.describe('Scripts', scripts)
        builds = bool(self.BUILDS_FILE.search(lowered)) and bool(self.SAVES_FILE.search(lowered))
        encoded = ScriptSigns.longest_encoded_run(text) >= self.LONG_ENCODED_RUN
        if builds and (self.DECODES.search(lowered) or encoded):
            report.danger('Builds a hidden file and saves it to your computer when opened',
                          'The page carries a file inside its own script, decodes it and triggers a '
                          'download ("HTML smuggling"). It is used to get malware past mail and chat '
                          'filters.', Finding.BEHAVIOUR)
        elif builds:
            report.warn('Can save a file to your computer when opened', '', Finding.BEHAVIOUR)
        if self.PASSWORD.search(lowered):
            report.warn('Asks for a password',
                        'A sign-in page that arrives as a file is the standard phishing trick: it looks '
                        'like a real service and sends what you type to someone else. Real services do '
                        'not send their sign-in page as an attachment.', Finding.BEHAVIOUR)
        targets = WebAddresses()
        for number, form in enumerate(self.FORM.finditer(text)):
            if number >= self.MAX_FORMS:
                break
            target = self.FORM_TARGET.search(form.group())
            if target:
                targets.add(target.group(1))
        if targets:
            report.warn('Sends what you type to another site',
                        f'Its form posts to {targets.summary(3)}.', Finding.BEHAVIOUR)
        if self.REDIRECT.search(lowered):
            report.note('Can send you straight on to another address',
                        'The page redirects by itself. Check the address bar before typing anything.',
                        Finding.BEHAVIOUR)
        if self.SCRAMBLED.search(lowered) or (scripts and not builds and encoded):
            report.warn('Its script is scrambled to hide what it does', '', Finding.BEHAVIOUR)
        elif scripts:
            report.note('Runs scripts in your browser when opened', '', Finding.BEHAVIOUR)
        addresses.report_numeric(report, 'The page')
