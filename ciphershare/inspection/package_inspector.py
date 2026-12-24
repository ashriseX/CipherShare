"""Reading a CipherShare package or key file."""
from ..engines.engine_registry import EngineRegistry
from ..errors import CipherShareError
from ..packages.package import Package
from .content_inspector import ContentInspector
from .file_name_inspector import FileNameInspector
from .file_kinds import FileKinds
from .file_type_detector import FileTypeDetector
from .finding import Finding
from .inspection_report import InspectionReport


class PackageInspector(ContentInspector):
    """An encrypted package can only say what it claims to hold. The content
    itself is checked after it has been unlocked."""

    def __init__(self):
        self._names = FileNameInspector()
        self._engines = EngineRegistry()

    def _method(self, algorithm) -> str:
        """The everyday name of an encryption method, with a remark if it is weak."""
        try:
            engine = self._engines.get(algorithm)
        except CipherShareError:
            return f'{algorithm} (not known to this version of CipherShare)'
        return engine.label if engine.secure else f'{engine.label} (a teaching cipher, easily broken)'

    def handles(self, kind) -> bool:
        return kind.key in ('cshare', 'cspub', 'cskey')

    def inspect(self, data: bytes, report: InspectionReport) -> None:
        if report.kind.key == 'cspub':
            report.note('A public key', 'Public keys are meant to be shared. Before you trust this one, '
                                        'compare its fingerprint with its owner over another channel.')
            return
        if report.kind.key == 'cskey':
            report.warn('This is a private key file',
                        'A private key is never meant to be sent to anyone else. If someone sent you '
                        'theirs, tell them to make a new key pair.')
            return
        try:
            package = Package.parse(data)
        except (CipherShareError, ValueError, UnicodeError) as problem:
            report.note('Looks like a CipherShare package, but it is damaged',
                        str(problem).splitlines()[0] if str(problem) else '')
            return
        inside = package.original_name
        report.describe('Encryption', self._method(package.algorithm))
        report.describe('File inside (as the package says)', inside)
        report.describe('Size of the file inside', f'{package.original_bytes:,} bytes')
        report.describe('Package created', report.when(package.header.get('created_utc', '')))
        if package.is_post_quantum:
            report.describe('Locked to key', str(package.recipient_fingerprint)[:16].upper() + '…')
            report.describe('Signed', ('by key ' + str(package.sender_fingerprint)[:16].upper()
                                       + '… (the Decrypt page checks the signature)')
                            if package.is_signed else 'no, so it does not show who made it')
        report.note('The content is encrypted and has not been checked yet',
                    'Nothing inside an encrypted package can be read without the key. Decrypt it in '
                    'CipherShare: the decrypted file is checked before you can save it.')
        trick = self._names.disguise(inside)
        if trick:
            report.danger('The file inside has a disguised name', trick, Finding.NAME)
        elif FileKinds.extension_runs_code(FileTypeDetector.extension(inside)):
            report.warn('The file inside is a program, script or shortcut',
                        f'The package says it holds "{InspectionReport.clean(inside, 120)}". Files of '
                        'that kind run when opened.', Finding.BEHAVIOUR)
