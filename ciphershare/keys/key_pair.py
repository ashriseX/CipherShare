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
    mlkem_seed: bytes = field(repr=False)        # kept out of logs and error reports
    x25519_private: bytes = field(repr=False)
    ed25519_private: bytes = field(default=b'', repr=False)
    mldsa_seed: bytes = field(default=b'', repr=False)

    MLKEM_SEED_BYTES = 64     # ML-KEM-768 private seed (d || z)
    X25519_BYTES = 32
    ED25519_BYTES = 32
    MLDSA_SEED_BYTES = 32     # ML-DSA-65 private seed
    CANNOT_SIGN = ('This key pair was made before signing was added, so it cannot sign. '
                   'Create a new key pair on the Keys page to sign what you send.')

    @classmethod
    def from_secrets(cls, owner, created, mlkem_seed, x25519_private,
                     ed25519_private=b'', mldsa_seed=b'') -> 'KeyPair':
        """Rebuild the public half from the private material, so the two always agree."""
        PostQuantumSupport.require()
        signing = bool(ed25519_private or mldsa_seed)
        if signing:
            PostQuantumSupport.require_signing()
        try:
            if len(mlkem_seed) != cls.MLKEM_SEED_BYTES or len(x25519_private) != cls.X25519_BYTES:
                raise ValueError('wrong private key length')
            kem = PostQuantumSupport.mlkem.MLKEM768PrivateKey.from_seed_bytes(mlkem_seed)
            ecdh = PostQuantumSupport.x25519.X25519PrivateKey.from_private_bytes(x25519_private)
            ed25519_public = mldsa_public = b''
            if signing:
                if len(ed25519_private) != cls.ED25519_BYTES or len(mldsa_seed) != cls.MLDSA_SEED_BYTES:
                    raise ValueError('wrong signing key length')
                ed25519_public = PostQuantumSupport.ed25519.Ed25519PrivateKey.from_private_bytes(
                    ed25519_private).public_key().public_bytes_raw()
                mldsa_public = PostQuantumSupport.mldsa.MLDSA65PrivateKey.from_seed_bytes(
                    mldsa_seed).public_key().public_bytes_raw()
        except (ValueError, TypeError) as ex:
            raise CipherShareError('Invalid private key material.') from ex
        public = PublicKey(kem.public_key().public_bytes_raw(), ecdh.public_key().public_bytes_raw(),
                           owner, created, ed25519=ed25519_public, mldsa65=mldsa_public)
        return cls(public, bytes(mlkem_seed), bytes(x25519_private),
                   bytes(ed25519_private), bytes(mldsa_seed))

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
        secrets = [PostQuantumSupport.mlkem.MLKEM768PrivateKey.generate().private_bytes_raw(),
                   PostQuantumSupport.x25519.X25519PrivateKey.generate().private_bytes_raw()]
        if signing:
            PostQuantumSupport.require_signing()
            secrets += [PostQuantumSupport.ed25519.Ed25519PrivateKey.generate().private_bytes_raw(),
                        PostQuantumSupport.mldsa.MLDSA65PrivateKey.generate().private_bytes_raw()]
        return cls.from_secrets(owner, Stopwatch.utc_now(), *secrets)

    @property
    def fingerprint(self) -> str:
        return self.public.fingerprint

    @property
    def owner(self) -> str:
        return self.public.owner

    @property
    def can_sign(self) -> bool:
        return self.public.has_signing_keys

    def decapsulate(self, mlkem_ciphertext: bytes) -> bytes:
        """ML-KEM: the shared secret carried by a ciphertext. A wrong or altered
        ciphertext gives an unrelated secret instead of an error."""
        return PostQuantumSupport.mlkem.MLKEM768PrivateKey.from_seed_bytes(
            self.mlkem_seed).decapsulate(mlkem_ciphertext)

    def exchange(self, peer_x25519_public: bytes) -> bytes:
        """X25519: the secret shared with the holder of ``peer_x25519_public``."""
        x25519 = PostQuantumSupport.x25519
        return x25519.X25519PrivateKey.from_private_bytes(self.x25519_private).exchange(
            x25519.X25519PublicKey.from_public_bytes(peer_x25519_public))

    def sign(self, message: bytes) -> tuple:
        """The Ed25519 signature and the ML-DSA-65 signature over ``message``."""
        if not self.can_sign:
            raise CipherShareError(self.CANNOT_SIGN)
        PostQuantumSupport.require_signing()
        return (PostQuantumSupport.ed25519.Ed25519PrivateKey.from_private_bytes(
                    self.ed25519_private).sign(message),
                PostQuantumSupport.mldsa.MLDSA65PrivateKey.from_seed_bytes(
                    self.mldsa_seed).sign(message))
