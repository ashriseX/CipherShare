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

    # ------------------------------------------------------------ encrypting
    def _seal(self, data, header, metrics, credentials):
        recipient = credentials.recipient
        if isinstance(recipient, KeyPair):
            recipient = recipient.public
        if not isinstance(recipient, PublicKey):
            raise CipherShareError("Choose the recipient's public key first.")
        signer = credentials.signer
        if signer is not None and not isinstance(signer, KeyPair):
            raise CipherShareError('Unlock the key pair you want to sign with first.')
        if signer is not None and not signer.can_sign:
            raise CipherShareError(KeyPair.CANNOT_SIGN)

        # 1. The header names the receiver and, in a signed package, the sender.
        header['version'] = 3
        header['recipient_key'] = recipient.fingerprint
        if signer is not None:
            header['version'] = PackageValidator.SIGNED_VERSION
            header['sender_key'] = signer.fingerprint
        # 2. A random AES-256 key, used for this one file only.
        file_key = AESGCM.generate_key(bit_length=256)
        # 3. The file key is locked to the receiver's public key.
        watch = Stopwatch()
        header['kem'] = FileKeyEnvelope.seal(self.algorithm, recipient, file_key)
        metrics['key_wrap_ms'] = watch.elapsed_ms()
        # 4. The file is encrypted with the file key. The whole header, locked
        #    file key included, is authenticated with it.
        document = AesGcmEngine.seal_bytes(file_key, data, header, metrics)
        # 5. The sender signs the finished package.
        if signer is not None:
            watch = Stopwatch()
            document['signature'] = PackageSignature.sign(Package(document), signer)
            metrics['sign_ms'] = watch.elapsed_ms()
        return document

    # ------------------------------------------------------------ decrypting
    def _open(self, package, metrics, credentials):
        # 1. The sender's signature, when the sender's public key is here.
        watch = Stopwatch()
        if self._check_signature(package, credentials):
            metrics['signature_ms'] = watch.elapsed_ms()
        # 2. The file key, unlocked with the receiver's private key.
        watch = Stopwatch()
        file_key = self._file_key(package, credentials)
        metrics['key_unlock_ms'] = watch.elapsed_ms()
        # 3. The file, decrypted with the file key.
        watch = Stopwatch()
        data = AesGcmEngine.open_bytes(file_key, package, 'AES-GCM authentication failed. The package '
                                                          'was modified; no output saved.')
        metrics['cipher_ms'] = watch.elapsed_ms()
        return data

    def _authenticate(self, package, credentials):
        self._check_signature(package, credentials)
        file_key = self._file_key(package, credentials)
        AesGcmEngine.open_bytes(file_key, package, 'AES-GCM authentication failed.')

    @staticmethod
    def _check_signature(package: Package, credentials) -> bool:
        """Check the sender's signature when the sender's public key was given;
        a signature that does not match raises. Returns whether a check was made.
        Without that key the signature stays unchecked; whoever calls must then
        say so and not name a sender."""
        if not package.is_signed or credentials.sender is None:
            return False
        PackageSignature.verify(package, credentials.sender)
        return True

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
