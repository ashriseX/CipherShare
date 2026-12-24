"""The half of a key pair that may be given to anyone."""
from dataclasses import dataclass, field
import hashlib

from cryptography.exceptions import InvalidSignature

from ..errors import CipherShareError
from .post_quantum_support import PostQuantumSupport


@dataclass(frozen=True)
class PublicKey:
    """The public keys of one person, which belong together.

    Senders lock files to the ML-KEM-768 and X25519 keys. Receivers check a
    sender's signature with the Ed25519 and ML-DSA-65 keys; key pairs made
    before signing was added have neither of those two.

    The owner name is only a label that anyone could type; the fingerprint,
    computed here from the key bytes, is what identifies a key. An instance can
    only exist if every key in it is well formed.
    """

    mlkem768: bytes
    x25519: bytes
    owner: str = ''
    created_utc: str = ''
    # The signing keys: both or neither. Given by name only.
    ed25519: bytes = field(default=b'', kw_only=True)
    mldsa65: bytes = field(default=b'', kw_only=True)
    fingerprint: str = field(init=False, default='')

    MLKEM_BYTES = 1184      # ML-KEM-768 encapsulation key
    X25519_BYTES = 32
    ED25519_BYTES = 32
    MLDSA_BYTES = 1952      # ML-DSA-65 verification key
    FINGERPRINT_LABEL = b'CipherShare-key-fingerprint-v1\x00'
    SIGNING_FINGERPRINT_LABEL = b'CipherShare-key-fingerprint-v2\x00'

    def __post_init__(self):
        PostQuantumSupport.require()
        signing = bool(self.ed25519 or self.mldsa65)
        if signing:
            PostQuantumSupport.require_signing()
        try:
            if len(self.mlkem768) != self.MLKEM_BYTES or len(self.x25519) != self.X25519_BYTES:
                raise ValueError('wrong public key length')
            PostQuantumSupport.mlkem.MLKEM768PublicKey.from_public_bytes(self.mlkem768)
            PostQuantumSupport.x25519.X25519PublicKey.from_public_bytes(self.x25519)
            if signing:
                if len(self.ed25519) != self.ED25519_BYTES or len(self.mldsa65) != self.MLDSA_BYTES:
                    raise ValueError('wrong signing key length')
                PostQuantumSupport.ed25519.Ed25519PublicKey.from_public_bytes(self.ed25519)
                PostQuantumSupport.mldsa.MLDSA65PublicKey.from_public_bytes(self.mldsa65)
        except (ValueError, TypeError) as ex:
            raise CipherShareError('This is not a valid CipherShare public key.') from ex
        # Frozen dataclass: the computed fields are set once, here.
        for name in ('mlkem768', 'x25519', 'ed25519', 'mldsa65'):
            object.__setattr__(self, name, bytes(getattr(self, name)))
        object.__setattr__(self, 'fingerprint', self.fingerprint_of(
            self.mlkem768, self.x25519, self.ed25519, self.mldsa65))

    @classmethod
    def fingerprint_of(cls, mlkem_public: bytes, x25519_public: bytes,
                       ed25519_public: bytes = b'', mldsa_public: bytes = b'') -> str:
        """SHA-256 over every public key: the value two people compare to be
        sure a public key file was not swapped on the way.

        The signing keys are part of it. Otherwise somebody could put their own
        signing keys into a copy of your public key file, keep your
        fingerprint, and sign in your name. Each key has a fixed length, so
        joining them end to end cannot be read two ways.
        """
        if ed25519_public or mldsa_public:
            return hashlib.sha256(cls.SIGNING_FINGERPRINT_LABEL + mlkem_public + x25519_public
                                  + ed25519_public + mldsa_public).hexdigest()
        return hashlib.sha256(cls.FINGERPRINT_LABEL + mlkem_public + x25519_public).hexdigest()

    @staticmethod
    def format_fingerprint(digest: str, separator: str = '\n') -> str:
        """Upper-case groups of four in two halves, easy to read aloud."""
        text = str(digest).upper()
        groups = [text[i:i + 4] for i in range(0, len(text), 4)]
        half = len(groups) // 2
        return ' '.join(groups[:half]) + separator + ' '.join(groups[half:])

    @staticmethod
    def validate_owner(owner) -> str:
        owner = ' '.join(str(owner or '').split())
        if not 1 <= len(owner) <= 60 or not owner.isprintable():
            raise CipherShareError('Key owner name must contain 1–60 printable characters.')
        return owner

    @property
    def has_signing_keys(self) -> bool:
        """Whether signatures made by this key's owner can be checked."""
        return bool(self.ed25519)

    def formatted_fingerprint(self, separator: str = '\n') -> str:
        return self.format_fingerprint(self.fingerprint, separator)

    def encapsulate(self):
        """ML-KEM: a fresh shared secret and the ciphertext that carries it."""
        return PostQuantumSupport.mlkem.MLKEM768PublicKey.from_public_bytes(self.mlkem768).encapsulate()

    def verifies(self, message: bytes, ed25519_signature: bytes, mldsa_signature: bytes) -> bool:
        """Whether BOTH signatures over ``message`` were made with the private
        halves of this key. One good signature out of two is not enough."""
        if not self.has_signing_keys:
            return False
        PostQuantumSupport.require_signing()
        try:
            PostQuantumSupport.ed25519.Ed25519PublicKey.from_public_bytes(self.ed25519).verify(
                ed25519_signature, message)
            PostQuantumSupport.mldsa.MLDSA65PublicKey.from_public_bytes(self.mldsa65).verify(
                mldsa_signature, message)
        except (InvalidSignature, ValueError, TypeError):
            return False
        return True
