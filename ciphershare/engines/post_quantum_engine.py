"""Engines that lock a file to a recipient's public key."""
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ..algorithm import Algorithm
from ..errors import CipherShareError
from ..keys.key_pair import KeyPair
from ..keys.post_quantum_support import PostQuantumSupport
from ..keys.public_key import PublicKey
from ..packages.package import Package
from ..packages.package_validator import PackageValidator
from ..stopwatch import Stopwatch
from .aes_gcm_engine import AesGcmEngine
from .engine import Engine
from .file_key_envelope import FileKeyEnvelope
from .package_signature import PackageSignature


class PostQuantumEngine(Engine):
    """ML-KEM-768 (FIPS 203), alone or combined with X25519, protects a fresh
    AES-256 file key; AES-256-GCM encrypts the file itself.

    No secret is exchanged: the sender needs only the receiver's public key.
    Such a package proves it was not altered, but not who made it, because
    anyone holding the public key can create one. A sender who also signs it
    (see PackageSignature) shows who made it.
    """

    any_file_type = True
    key_kind = 'key_pair'

    LABELS = {
        Algorithm.PQ_MLKEM: ('ML-KEM-768',
                             'Post-quantum: ML-KEM-768 locks the file to the receiver\'s public key.'),
        Algorithm.PQ_X25519_MLKEM: ('X25519 + ML-KEM-768',
                                    'Post-quantum and classical together: safe unless both are broken.'),
    }

    def __init__(self, algorithm: str = Algorithm.PQ_X25519_MLKEM):
        if algorithm not in Algorithm.POST_QUANTUM:
            raise CipherShareError('Unsupported encryption method.')
        self.algorithm = algorithm
        self.label, self.summary = self.LABELS[algorithm]

    @property
    def available(self) -> bool:
        return PostQuantumSupport.available

    def _seal(self, data, text, header, metrics, credentials):
        recipient = credentials.recipient
        if isinstance(recipient, KeyPair):
            recipient = recipient.public
        if not isinstance(recipient, PublicKey):
            raise CipherShareError("Choose the recipient's public key first.")
        signer = credentials.signer
        if signer is not None and not isinstance(signer, KeyPair):
            raise CipherShareError('Unlock the key pair you want to sign with first.')
        header['version'] = 3
        header['recipient_key'] = recipient.fingerprint
        if signer is not None:
            if not signer.can_sign:
                raise CipherShareError(KeyPair.CANNOT_SIGN)
            # The sender is named in the header, so the file key authenticates it too.
            header['version'] = PackageValidator.SIGNED_VERSION
            header['sender_key'] = signer.fingerprint
        file_key = AESGCM.generate_key(bit_length=256)   # fresh for every package
        watch = Stopwatch()
        header['kem'] = FileKeyEnvelope.seal(self.algorithm, recipient, file_key)
        metrics['key_wrap_ms'] = watch.elapsed_ms()
        # The whole header, including the locked file key, is authenticated with the file.
        document = AesGcmEngine.seal_bytes(file_key, data, header, metrics)
        if signer is not None:
            watch = Stopwatch()
            document['signature'] = PackageSignature.sign(Package(document), signer)
            metrics['sign_ms'] = watch.elapsed_ms()
        return document

    @staticmethod
    def _check_signature(package: Package, credentials, metrics: dict = None):
        """Check the sender's signature when the sender's public key was given.
        Without that key the signature stays unchecked; whoever calls must then
        say so and not name a sender."""
        if not package.is_signed or credentials.sender is None:
            return
        watch = Stopwatch()
        PackageSignature.verify(package, credentials.sender)
        if metrics is not None:
            metrics['signature_ms'] = watch.elapsed_ms()

    def _file_key(self, package: Package, credentials) -> bytes:
        key_pair = credentials.private_key
        if not isinstance(key_pair, KeyPair):
            raise CipherShareError('Unlock your private key first: choose the key pair and enter its passphrase.')
        if key_pair.fingerprint != package.recipient_fingerprint:
            raise CipherShareError(
                'This package was encrypted for a different key pair.\n'
                f'Package recipient: {PublicKey.format_fingerprint(package.recipient_fingerprint, " / ")}\n'
                f'Your key:          {key_pair.public.formatted_fingerprint(" / ")}')
        return FileKeyEnvelope.open(self.algorithm, key_pair, package.header['kem'])

    def _open(self, package, metrics, credentials):
        self._check_signature(package, credentials, metrics)
        watch = Stopwatch()
        file_key = self._file_key(package, credentials)
        metrics['key_unlock_ms'] = watch.elapsed_ms()
        watch = Stopwatch()
        data = AesGcmEngine.open_bytes(file_key, package, 'AES-GCM authentication failed. The package '
                                                          'was modified; no output saved.')
        metrics['cipher_ms'] = watch.elapsed_ms()
        return data

    def _authenticate(self, package, credentials):
        self._check_signature(package, credentials)
        AesGcmEngine.open_bytes(self._file_key(package, credentials), package,
                                'AES-GCM authentication failed.')
