"""A complete key pair, private halves included."""
from dataclasses import dataclass, field

from ..errors import CipherShareError
from ..stopwatch import Stopwatch
from .post_quantum_support import PostQuantumSupport
from .public_key import PublicKey


@dataclass(frozen=True)
class KeyPair:
    """A public key together with the private material that opens what was
    locked to it and signs what its owner sends. Lives in memory only while it
    is needed; on disk it exists only as a passphrase-sealed private key file.

    Key pairs made before signing was added have no signing halves: they still
    open files, but cannot sign.
    """

    public: PublicKey
    # repr=False keeps the private material out of logs and error reports.
    mlkem_seed: bytes = field(repr=False)
    x25519_private: bytes = field(repr=False)
    ed25519_private: bytes = field(default=b'', repr=False)
    mldsa_seed: bytes = field(default=b'', repr=False)

    MLKEM_SEED_BYTES = 64     # ML-KEM-768 private seed (d || z)
    X25519_BYTES = 32
    ED25519_BYTES = 32
    MLDSA_SEED_BYTES = 32     # ML-DSA-65 private seed
    CANNOT_SIGN = ('This key pair was made before signing was added, so it cannot sign. '
                   'Create a new key pair on the Keys page to sign what you send.')

    # ------------------------------------------------------------ making a key pair
    @classmethod
    def generate(cls, owner, signing=None) -> 'KeyPair':
        """A new key pair: ML-KEM-768 + X25519 to receive files, and Ed25519 +
        ML-DSA-65 to sign them. ``signing=False`` leaves the signing keys out,
        as key pairs were before signing was added; by default they are made
        whenever this install can sign."""
        PostQuantumSupport.require()
        owner = PublicKey.validate_owner(owner)
        if signing is None:
            signing = PostQuantumSupport.signing_available
        # The two private keys that open received files.
        mlkem_seed = PostQuantumSupport.mlkem.MLKEM768PrivateKey.generate().private_bytes_raw()
        x25519_private = PostQuantumSupport.x25519.X25519PrivateKey.generate().private_bytes_raw()
        # The two private keys that sign sent files.
        ed25519_private = mldsa_seed = b''
        if signing:
            PostQuantumSupport.require_signing()
            ed25519_private = PostQuantumSupport.ed25519.Ed25519PrivateKey.generate().private_bytes_raw()
            mldsa_seed = PostQuantumSupport.mldsa.MLDSA65PrivateKey.generate().private_bytes_raw()
        return cls.from_secrets(owner, Stopwatch.utc_now(), mlkem_seed, x25519_private,
                                ed25519_private, mldsa_seed)

    @classmethod
    def from_secrets(cls, owner, created, mlkem_seed, x25519_private,
                     ed25519_private=b'', mldsa_seed=b'') -> 'KeyPair':
        """Build a key pair from its private material. The public half is always
        worked out from the private half, so the two cannot disagree."""
        PostQuantumSupport.require()
        signing = bool(ed25519_private or mldsa_seed)
        if signing:
            PostQuantumSupport.require_signing()
        try:
            if len(mlkem_seed) != cls.MLKEM_SEED_BYTES or len(x25519_private) != cls.X25519_BYTES:
                raise ValueError('wrong private key length')
            mlkem_public = cls._mlkem_key(mlkem_seed).public_key().public_bytes_raw()
            x25519_public = cls._x25519_key(x25519_private).public_key().public_bytes_raw()
            ed25519_public = mldsa_public = b''
            if signing:
                if len(ed25519_private) != cls.ED25519_BYTES or len(mldsa_seed) != cls.MLDSA_SEED_BYTES:
                    raise ValueError('wrong signing key length')
                ed25519_public = cls._ed25519_key(ed25519_private).public_key().public_bytes_raw()
                mldsa_public = cls._mldsa_key(mldsa_seed).public_key().public_bytes_raw()
        except (ValueError, TypeError) as ex:
            raise CipherShareError('Invalid private key material.') from ex
        public = PublicKey(mlkem_public, x25519_public, owner, created,
                           ed25519=ed25519_public, mldsa65=mldsa_public)
        return cls(public, bytes(mlkem_seed), bytes(x25519_private),
                   bytes(ed25519_private), bytes(mldsa_seed))

    # ------------------------------------------------------------ the library's key objects
    @staticmethod
    def _mlkem_key(seed: bytes):
        return PostQuantumSupport.mlkem.MLKEM768PrivateKey.from_seed_bytes(seed)

    @staticmethod
    def _x25519_key(private: bytes):
        return PostQuantumSupport.x25519.X25519PrivateKey.from_private_bytes(private)

    @staticmethod
    def _ed25519_key(private: bytes):
        return PostQuantumSupport.ed25519.Ed25519PrivateKey.from_private_bytes(private)

    @staticmethod
    def _mldsa_key(seed: bytes):
        return PostQuantumSupport.mldsa.MLDSA65PrivateKey.from_seed_bytes(seed)

    # ------------------------------------------------------------ about the key pair
    @property
    def fingerprint(self) -> str:
        return self.public.fingerprint

    @property
    def owner(self) -> str:
        return self.public.owner

    @property
    def can_sign(self) -> bool:
        return self.public.has_signing_keys

    # ------------------------------------------------------------ using the private keys
    def decapsulate(self, mlkem_ciphertext: bytes) -> bytes:
        """ML-KEM: the shared secret carried by a ciphertext. A wrong or altered
        ciphertext gives an unrelated secret instead of an error."""
        return self._mlkem_key(self.mlkem_seed).decapsulate(mlkem_ciphertext)

    def exchange(self, peer_x25519_public: bytes) -> bytes:
        """X25519: the secret shared with the holder of ``peer_x25519_public``."""
        peer = PostQuantumSupport.x25519.X25519PublicKey.from_public_bytes(peer_x25519_public)
        return self._x25519_key(self.x25519_private).exchange(peer)

    def sign(self, message: bytes) -> tuple:
        """The Ed25519 signature and the ML-DSA-65 signature over ``message``."""
        if not self.can_sign:
            raise CipherShareError(self.CANNOT_SIGN)
        PostQuantumSupport.require_signing()
        ed25519_signature = self._ed25519_key(self.ed25519_private).sign(message)
        mldsa_signature = self._mldsa_key(self.mldsa_seed).sign(message)
        return ed25519_signature, mldsa_signature
