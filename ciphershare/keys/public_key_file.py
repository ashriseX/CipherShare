"""The .cspub file format."""
from ..codec import Codec
from ..errors import CipherShareError
from .key_document import KeyDocument
from .post_quantum_support import PostQuantumSupport
from .public_key import PublicKey


class PublicKeyFile:
    """Writes and reads public key files. They hold nothing secret."""

    EXTENSION = '.cspub'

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
            source = KeyDocument.load(source, 'public')
            ed25519 = mldsa65 = b''
            if source['version'] == KeyDocument.SIGNING_VERSION:
                ed25519 = Codec.unb64(source['ed25519'])
                mldsa65 = Codec.unb64(source['mldsa65'])
                if not ed25519 or not mldsa65:
                    raise ValueError('empty signing key')
            elif 'ed25519' in source or 'mldsa65' in source:
                raise ValueError('signing keys in a version 1 file')
            return PublicKey(Codec.unb64(source['mlkem768']), Codec.unb64(source['x25519']),
                             PublicKey.validate_owner(source.get('owner')),
                             str(source.get('created_utc', ''))[:40],
                             ed25519=ed25519, mldsa65=mldsa65)
        except CipherShareError:
            raise       # already a readable message
        except (KeyError, TypeError, ValueError, RecursionError) as ex:
            # a missing field, a wrong type, bad JSON or absurdly deep JSON
            raise CipherShareError('Invalid or damaged public key file.') from ex
