"""An encrypted file as CipherShare stores and sends it."""
import hashlib

from ..algorithm import Algorithm
from ..codec import Codec
from ..errors import CipherShareError
from .package_validator import PackageValidator


class Package:
    """A .cshare package: a JSON document with a header, the ciphertext and the
    values that authenticate them.

    Use ``Package.parse`` for anything that comes from outside; it validates
    first. The constructor is for documents an engine has just built itself.
    """

    MAGIC = PackageValidator.MAGIC
    EXTENSION = '.cshare'

    def __init__(self, document: dict):
        self.document = document

    @classmethod
    def parse(cls, source) -> 'Package':
        """Validate ``source`` (file bytes, text, a dictionary or a Package)."""
        if isinstance(source, Package):
            source = source.document
        return cls(PackageValidator.validate(source))

    # ------------------------------------------------------------ contents
    @property
    def header(self) -> dict:
        return self.document['header']

    @property
    def algorithm(self) -> str:
        return self.header['algorithm']

    @property
    def version(self) -> int:
        return self.header['version']

    @property
    def original_name(self) -> str:
        return self.header['original_name']

    @property
    def original_bytes(self) -> int:
        return self.header['original_bytes']

    @property
    def is_post_quantum(self) -> bool:
        return self.algorithm in Algorithm.POST_QUANTUM

    @property
    def recipient_fingerprint(self):
        """Fingerprint of the key pair a post-quantum package is locked to."""
        return self.header.get('recipient_key')

    @property
    def is_signed(self) -> bool:
        """Whether the package names a sender and carries their signature."""
        return self.version == PackageValidator.SIGNED_VERSION

    @property
    def sender_fingerprint(self):
        """Fingerprint of the key pair a signed package says it was made with."""
        return self.header.get('sender_key')

    @property
    def signature(self) -> dict:
        """The signature block of a signed package, still base64."""
        return self.document['signature']

    @property
    def ciphertext(self) -> bytes:
        return Codec.unb64(self.document['ciphertext'])

    @property
    def tag(self) -> bytes:
        return Codec.unb64(self.document['tag'])

    @property
    def nonce(self) -> bytes:
        return Codec.unb64(self.document['nonce'])

    @property
    def plaintext_check(self) -> bytes:
        return Codec.unb64(self.document['plaintext_check'])

    def header_bytes(self) -> bytes:
        """The exact bytes of the header that the authentication covers."""
        return Codec.canonical(self.header)

    # ------------------------------------------------------------ derived
    def to_bytes(self) -> bytes:
        """The file content of the package."""
        return Codec.pretty(self.document)

    def ciphertext_sha256(self) -> str:
        return hashlib.sha256(self.ciphertext).hexdigest()

    def ciphertext_text(self) -> str:
        """Ciphertext of a classical package as text, for the attack laboratory."""
        if self.algorithm in Algorithm.MODERN:
            raise CipherShareError('AES-GCM uses binary ciphertext; classical frequency attacks are not applicable.')
        try:
            return self.ciphertext.decode('utf-8')
        except UnicodeDecodeError as ex:
            raise CipherShareError('Ciphertext is not valid UTF-8.') from ex
