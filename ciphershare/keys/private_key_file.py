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

    Sealing takes three steps:

        1. scrypt turns the passphrase into a 256-bit key. scrypt is slow and
           memory-hungry on purpose, so guessing passphrases is expensive.
        2. The private halves are joined end to end.
        3. AES-256-GCM encrypts them with the key from step 1.

    The fingerprint is bound in as associated data, so a sealed blob cannot be
    moved to another file. Opening does the same steps the other way round.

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
    TAG_BYTES = 16
    DAMAGED = 'Invalid or damaged private key file.'
    UNSUPPORTED = 'Unsupported private key protection settings.'

    # ------------------------------------------------------------ shared steps
    @staticmethod
    def _passphrase_key(passphrase: bytes, kdf: dict) -> bytes:
        """scrypt: the AES key that a passphrase and a file's settings give."""
        scrypt = PostQuantumSupport.Scrypt(salt=Codec.unb64(kdf['salt']), length=32,
                                           n=kdf['n'], r=kdf['r'], p=kdf['p'])
        return scrypt.derive(passphrase)

    @classmethod
    def _associated_data(cls, version: int, fingerprint: str) -> bytes:
        """What AES-GCM authenticates along with the sealed halves: the label
        of the file version and the fingerprint of the key pair."""
        label = cls.SIGNING_LABEL if version == KeyDocument.SIGNING_VERSION else cls.LABEL
        return label + bytes.fromhex(fingerprint)

    # ------------------------------------------------------------ sealing
    @classmethod
    def seal(cls, key_pair: KeyPair, passphrase) -> dict:
        PostQuantumSupport.require()
        passphrase_bytes = Passphrase.to_bytes(passphrase, creating=True)
        version = KeyDocument.version_for(key_pair.can_sign)
        # 1. Passphrase -> AES key. The salt is random, so the same passphrase
        #    gives a different key in every file.
        kdf = {'name': 'scrypt', 'n': cls.SCRYPT_N, 'r': cls.SCRYPT_R, 'p': cls.SCRYPT_P,
               'salt': Codec.b64(secrets.token_bytes(cls.SALT_BYTES))}
        aes_key = cls._passphrase_key(passphrase_bytes, kdf)
        # 2. The private halves, end to end. A key pair that cannot sign has
        #    empty signing halves, so they add nothing.
        private_halves = (key_pair.mlkem_seed + key_pair.x25519_private
                          + key_pair.ed25519_private + key_pair.mldsa_seed)
        # 3. Encrypt them.
        nonce = secrets.token_bytes(cls.NONCE_BYTES)
        sealed = AESGCM(aes_key).encrypt(nonce, private_halves,
                                         cls._associated_data(version, key_pair.fingerprint))
        return {'magic': KeyDocument.PRIVATE_MAGIC, 'version': version,
                'owner': key_pair.owner, 'created_utc': key_pair.public.created_utc,
                'fingerprint': key_pair.fingerprint, 'kdf': kdf,
                'nonce': Codec.b64(nonce), 'sealed': Codec.b64(sealed)}

    @classmethod
    def to_bytes(cls, key_pair: KeyPair, passphrase) -> bytes:
        return Codec.pretty(cls.seal(key_pair, passphrase))

    # ------------------------------------------------------------ checking
    @classmethod
    def _checked(cls, source) -> dict:
        """The document with every field checked that can be checked without the passphrase."""
        source = KeyDocument.load(source, 'private')
        kdf = source['kdf']
        fingerprint = source['fingerprint']
        cls._check_kdf(kdf)
        # The sealed part is the private halves plus the 16-byte AES-GCM tag.
        sealed_bytes = KeyPair.MLKEM_SEED_BYTES + KeyPair.X25519_BYTES + cls.TAG_BYTES
        if source['version'] == KeyDocument.SIGNING_VERSION:
            sealed_bytes += KeyPair.ED25519_BYTES + KeyPair.MLDSA_SEED_BYTES
        if len(Codec.unb64(source['nonce'])) != cls.NONCE_BYTES:
            raise CipherShareError(cls.DAMAGED)
        if len(Codec.unb64(source['sealed'])) != sealed_bytes:
            raise CipherShareError(cls.DAMAGED)
        if not isinstance(fingerprint, str) or not re.fullmatch(r'[0-9a-f]{64}', fingerprint):
            raise CipherShareError(cls.DAMAGED)
        PublicKey.validate_owner(source.get('owner'))
        return source

    @classmethod
    def _check_kdf(cls, kdf):
        """Fixed choices only: a hostile key file must not be able to demand huge memory."""
        if not isinstance(kdf, dict) or kdf.get('name') != 'scrypt':
            raise CipherShareError(cls.UNSUPPORTED)
        if type(kdf.get('n')) is not int or kdf['n'] not in cls.SCRYPT_ALLOWED_N:
            raise CipherShareError(cls.UNSUPPORTED)
        if type(kdf.get('r')) is not int or kdf['r'] != cls.SCRYPT_R:
            raise CipherShareError(cls.UNSUPPORTED)
        if type(kdf.get('p')) is not int or kdf['p'] != cls.SCRYPT_P:
            raise CipherShareError(cls.UNSUPPORTED)
        if len(Codec.unb64(kdf['salt'])) != cls.SALT_BYTES:
            raise CipherShareError(cls.UNSUPPORTED)

    @classmethod
    def describe(cls, source) -> dict:
        """Owner, date and claimed fingerprint of a private key file, without unlocking it."""
        try:
            source = cls._checked(source)
            return {'owner': PublicKey.validate_owner(source.get('owner')),
                    'created_utc': str(source.get('created_utc', ''))[:40],
                    'fingerprint': source['fingerprint']}
        except CipherShareError:
            raise       # already a readable message
        except (KeyError, TypeError, ValueError, RecursionError) as ex:
            raise CipherShareError(cls.DAMAGED) from ex

    # ------------------------------------------------------------ opening
    @classmethod
    def open(cls, source, passphrase) -> KeyPair:
        """Unlock a .cskey document (file bytes, text or parsed JSON) with its passphrase."""
        PostQuantumSupport.require()
        try:
            source = cls._checked(source)
            fingerprint = source['fingerprint']
            # 1. Passphrase -> AES key, with the settings and salt stored in the file.
            aes_key = cls._passphrase_key(Passphrase.to_bytes(passphrase), source['kdf'])
            # 2. Decrypt. A wrong passphrase gives a wrong key, and AES-GCM then
            #    refuses the data instead of returning nonsense.
            try:
                private_halves = AESGCM(aes_key).decrypt(
                    Codec.unb64(source['nonce']), Codec.unb64(source['sealed']),
                    cls._associated_data(source['version'], fingerprint))
            except InvalidTag as ex:
                raise CipherShareError('Wrong passphrase, or the private key file has been modified.') from ex
            # 3. Cut the halves apart, in the order they were sealed. In a
            #    version 1 file the two signing halves come out empty.
            mlkem_end = KeyPair.MLKEM_SEED_BYTES
            x25519_end = mlkem_end + KeyPair.X25519_BYTES
            ed25519_end = x25519_end + KeyPair.ED25519_BYTES
            key_pair = KeyPair.from_secrets(
                PublicKey.validate_owner(source.get('owner')),
                str(source.get('created_utc', ''))[:40],
                mlkem_seed=private_halves[:mlkem_end],
                x25519_private=private_halves[mlkem_end:x25519_end],
                ed25519_private=private_halves[x25519_end:ed25519_end],
                mldsa_seed=private_halves[ed25519_end:])
            # 4. The rebuilt key pair must be the one the file says it holds.
            if key_pair.fingerprint != fingerprint:
                raise CipherShareError('Private key file is inconsistent; do not use it.')
            return key_pair
        except CipherShareError:
            raise       # already a readable message
        except (KeyError, TypeError, ValueError, RecursionError) as ex:
            raise CipherShareError(cls.DAMAGED) from ex
