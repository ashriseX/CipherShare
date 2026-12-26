"""What public and private key files have in common."""
import json

from ..errors import CipherShareError
from ..limits import Limits


class KeyDocument:
    """Reads the JSON envelope of a key file and checks it is the expected kind.

    Version 1 files hold the keys that receive files. Version 2 files hold the
    signing keys as well. The version and the keys always go together: a
    version 1 file never has signing keys, a version 2 file always does.
    """

    VERSION = 1             # ML-KEM-768 + X25519
    SIGNING_VERSION = 2     # the same, with Ed25519 + ML-DSA-65 signing keys
    VERSIONS = (VERSION, SIGNING_VERSION)
    PUBLIC_MAGIC = 'CIPHERSHARE-PUBLIC-KEY'
    PRIVATE_MAGIC = 'CIPHERSHARE-PRIVATE-KEY'

    @classmethod
    def version_for(cls, signing: bool) -> int:
        return cls.SIGNING_VERSION if signing else cls.VERSION

    @classmethod
    def load(cls, source, kind: str) -> dict:
        """The key file as a dictionary. ``source`` is file bytes, file text or
        already-parsed JSON; ``kind`` is 'public' or 'private'."""
        if kind == 'public':
            magic, other_magic = cls.PUBLIC_MAGIC, cls.PRIVATE_MAGIC
            wrong_kind = 'This is a PRIVATE key file. Choose the public key file (.cspub) instead.'
        else:
            magic, other_magic = cls.PRIVATE_MAGIC, cls.PUBLIC_MAGIC
            wrong_kind = 'This is a PUBLIC key file. Choose your private key file (.cskey) instead.'
        if isinstance(source, str):
            source = source.encode('utf-8')
        if isinstance(source, bytes):
            if len(source) > Limits.MAX_KEY_FILE_BYTES:
                raise CipherShareError('Key file exceeds size limit.')
            source = json.loads(source.decode('utf-8'))
        if not isinstance(source, dict):
            raise CipherShareError(f'This is not a CipherShare {kind} key file.')
        if source.get('magic') == other_magic:
            raise CipherShareError(wrong_kind)
        if source.get('magic') != magic:
            raise CipherShareError(f'This is not a CipherShare {kind} key file.')
        if type(source.get('version')) is not int or source['version'] not in cls.VERSIONS:
            raise CipherShareError('Unsupported key file version.')
        return source
