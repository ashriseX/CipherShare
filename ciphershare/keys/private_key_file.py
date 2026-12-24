"""The .cskey file format."""
import re
import secrets

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ..codec import Codec
from ..errors import CipherShareError
from .key_document import KeyDocument
from .key_pair import KeyPair
from .passphrase import Passphrase
from .post_quantum_support import PostQuantumSupport
from .public_key import PublicKey


class PrivateKeyFile:
    """Seals a key pair's private halves under a passphrase and opens them again.

    The passphrase goes through scrypt (deliberately slow and memory-hungry, so
    guessing is expensive) and the result keys AES-256-GCM. The fingerprint is
    bound in as associated data, so a sealed blob cannot be moved to another file.

    A version 1 file seals the two halves that open files. A version 2 file
    seals the two signing halves after them.
    """

    EXTENSION = '.cskey'
    LABEL = b'CipherShare-private-key-v1'
    SIGNING_LABEL = b'CipherShare-private-key-v2'
    SCRYPT_N = 2 ** 17             # about 128 MiB and a third of a second per unlock
    SCRYPT_ALLOWED_N = (2 ** 15, 2 ** 16, 2 ** 17, 2 ** 18)
    SCRYPT_R = 8
    SCRYPT_P = 1
    SALT_BYTES = 16
    NONCE_BYTES = 12

    @classmethod
    def _passphrase_key(cls, passphrase: bytes, kdf: dict) -> bytes:
        return PostQuantumSupport.Scrypt(salt=Codec.unb64(kdf['salt']), length=32, n=kdf['n'],
                                         r=kdf['r'], p=kdf['p']).derive(passphrase)

    @classmethod
    def _label(cls, version: int) -> bytes:
        return cls.SIGNING_LABEL if version == KeyDocument.SIGNING_VERSION else cls.LABEL

    @staticmethod
    def _secret_bytes(version: int) -> int:
        """How many bytes of private material a file of this version seals."""
        size = KeyPair.MLKEM_SEED_BYTES + KeyPair.X25519_BYTES
        if version == KeyDocument.SIGNING_VERSION:
            size += KeyPair.ED25519_BYTES + KeyPair.MLDSA_SEED_BYTES
        return size

    @classmethod
    def seal(cls, key_pair: KeyPair, passphrase) -> dict:
        PostQuantumSupport.require()
        secret = Passphrase.to_bytes(passphrase, creating=True)
        version = KeyDocument.version_for(key_pair.can_sign)
        kdf = {'name': 'scrypt', 'n': cls.SCRYPT_N, 'r': cls.SCRYPT_R, 'p': cls.SCRYPT_P,
               'salt': Codec.b64(secrets.token_bytes(cls.SALT_BYTES))}
        nonce = secrets.token_bytes(cls.NONCE_BYTES)
        sealed = AESGCM(cls._passphrase_key(secret, kdf)).encrypt(
            nonce, (key_pair.mlkem_seed + key_pair.x25519_private
                    + key_pair.ed25519_private + key_pair.mldsa_seed),
            cls._label(version) + bytes.fromhex(key_pair.fingerprint))
        return {'magic': KeyDocument.PRIVATE_MAGIC, 'version': version,
                'owner': key_pair.owner, 'created_utc': key_pair.public.created_utc,
                'fingerprint': key_pair.fingerprint, 'kdf': kdf,
                'nonce': Codec.b64(nonce), 'sealed': Codec.b64(sealed)}

    @classmethod
    def to_bytes(cls, key_pair: KeyPair, passphrase) -> bytes:
        return Codec.pretty(cls.seal(key_pair, passphrase))

    @classmethod
    def _checked(cls, source) -> dict:
        """The document with every field checked that can be checked without the passphrase."""
        source = KeyDocument.load(
            source, KeyDocument.PRIVATE_MAGIC, KeyDocument.PUBLIC_MAGIC,
            'This is a PUBLIC key file. Choose your private key file (.cskey) instead.', 'private')
        kdf = source['kdf']
        claimed = source['fingerprint']
        # Fixed choices only: a hostile key file must not be able to demand huge memory.
        if (not isinstance(kdf, dict) or kdf.get('name') != 'scrypt'
                or type(kdf.get('n')) is not int or kdf['n'] not in cls.SCRYPT_ALLOWED_N
                or type(kdf.get('r')) is not int or kdf['r'] != cls.SCRYPT_R
                or type(kdf.get('p')) is not int or kdf['p'] != cls.SCRYPT_P
                or len(Codec.unb64(kdf['salt'])) != cls.SALT_BYTES):
            raise CipherShareError('Unsupported private key protection settings.')
        sealed_size = cls._secret_bytes(source['version']) + 16
        if (len(Codec.unb64(source['nonce'])) != cls.NONCE_BYTES
                or len(Codec.unb64(source['sealed'])) != sealed_size
                or not isinstance(claimed, str) or not re.fullmatch(r'[0-9a-f]{64}', claimed)):
            raise CipherShareError('Invalid or damaged private key file.')
        PublicKey.validate_owner(source.get('owner'))
        return source

    @classmethod
    def describe(cls, source) -> dict:
        """Owner, date and claimed fingerprint of a private key file, without unlocking it."""
        try:
            source = cls._checked(source)
            return {'owner': PublicKey.validate_owner(source.get('owner')),
                    'created_utc': str(source.get('created_utc', ''))[:40],
                    'fingerprint': source['fingerprint']}
        except CipherShareError:
            raise
        except (KeyError, TypeError, ValueError, RecursionError) as ex:
            raise CipherShareError('Invalid or damaged private key file.') from ex

    @classmethod
    def open(cls, source, passphrase) -> KeyPair:
        """Unlock a .cskey document (file bytes, text or parsed JSON) with its passphrase."""
        PostQuantumSupport.require()
        try:
            source = cls._checked(source)
            claimed = source['fingerprint']
            key = cls._passphrase_key(Passphrase.to_bytes(passphrase), source['kdf'])
            try:
                secret = AESGCM(key).decrypt(Codec.unb64(source['nonce']), Codec.unb64(source['sealed']),
                                             cls._label(source['version']) + bytes.fromhex(claimed))
            except InvalidTag as ex:
                raise CipherShareError('Wrong passphrase, or the private key file has been modified.') from ex
            # The halves in the order they were sealed; a version 1 file has only the first two.
            parts, start = [], 0
            for size in (KeyPair.MLKEM_SEED_BYTES, KeyPair.X25519_BYTES,
                         KeyPair.ED25519_BYTES, KeyPair.MLDSA_SEED_BYTES):
                parts.append(secret[start:start + size])
                start += size
            key_pair = KeyPair.from_secrets(PublicKey.validate_owner(source.get('owner')),
                                            str(source.get('created_utc', ''))[:40], *parts)
            if key_pair.fingerprint != claimed:
                raise CipherShareError('Private key file is inconsistent; do not use it.')
            return key_pair
        except CipherShareError:
            raise
        except (KeyError, TypeError, ValueError, RecursionError) as ex:
            raise CipherShareError('Invalid or damaged private key file.') from ex
