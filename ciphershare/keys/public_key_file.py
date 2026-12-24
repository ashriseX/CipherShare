"""The .cspub file format."""
from ..codec import Codec
from ..errors import CipherShareError
from .key_document import KeyDocument
from .post_quantum_support import PostQuantumSupport
from .public_key import PublicKey


class PublicKeyFile:
    """Writes and reads public key files. They hold nothing secret."""

    EXTENSION = '.cspub'
    SIGNING_FIELDS = ('ed25519', 'mldsa65')

    @staticmethod
    def to_document(key: PublicKey) -> dict:
        document = {'magic': KeyDocument.PUBLIC_MAGIC,
                    'version': KeyDocument.version_for(key.has_signing_keys),
                    'owner': key.owner, 'created_utc': key.created_utc,
                    'mlkem768': Codec.b64(key.mlkem768), 'x25519': Codec.b64(key.x25519)}
        if key.has_signing_keys:
            document['ed25519'] = Codec.b64(key.ed25519)
            document['mldsa65'] = Codec.b64(key.mldsa65)
        return document

    @classmethod
    def to_bytes(cls, key: PublicKey) -> bytes:
        return Codec.pretty(cls.to_document(key))

    @classmethod
    def parse(cls, source) -> PublicKey:
        """Read a .cspub document (file bytes, text or parsed JSON)."""
        PostQuantumSupport.require()
        try:
            source = KeyDocument.load(
                source, KeyDocument.PUBLIC_MAGIC, KeyDocument.PRIVATE_MAGIC,
                'This is a PRIVATE key file. Choose the public key file (.cspub) instead.', 'public')
            signing = {}
            if source['version'] == KeyDocument.SIGNING_VERSION:
                signing = {name: Codec.unb64(source[name]) for name in cls.SIGNING_FIELDS}
                if not all(signing.values()):
                    raise ValueError('empty signing key')
            elif any(name in source for name in cls.SIGNING_FIELDS):
                raise ValueError('signing keys in a version 1 file')
            return PublicKey(Codec.unb64(source['mlkem768']), Codec.unb64(source['x25519']),
                             PublicKey.validate_owner(source.get('owner')),
                             str(source.get('created_utc', ''))[:40], **signing)
        except CipherShareError:
            raise
        except (KeyError, TypeError, ValueError, RecursionError) as ex:
            raise CipherShareError('Invalid or damaged public key file.') from ex
