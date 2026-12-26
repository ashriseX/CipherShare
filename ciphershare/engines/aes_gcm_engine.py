"""Engine for AES-256-GCM with a shared key."""
import secrets

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ..algorithm import Algorithm
from ..codec import Codec
from ..errors import CipherShareError
from ..keys.aes_key import AesKey
from ..packages.package import Package
from ..stopwatch import Stopwatch
from .engine import Engine


class AesGcmEngine(Engine):
    """Modern authenticated encryption. Sender and receiver share one 256-bit
    key, which has to reach the receiver over a separate trusted channel.

    The header is passed as associated data, so the tag covers it too.
    """

    algorithm = Algorithm.AES
    label = 'AES-256-GCM'
    summary = 'Modern encryption with one shared key.'
    any_file_type = False
    key_kind = 'aes'
    NONCE_BYTES = 12
    TAG_BYTES = 16

    # ------------------------------------------------------------ AES-GCM itself
    # The post-quantum engines use these two methods as well, with a file key
    # of their own in place of the shared key.
    @classmethod
    def seal_bytes(cls, key: bytes, data: bytes, header: dict, metrics: dict) -> dict:
        """Encrypt ``data`` and return the package document."""
        nonce = secrets.token_bytes(cls.NONCE_BYTES)     # fresh for every package, never reused
        watch = Stopwatch()
        # The library returns the ciphertext with the 16-byte tag on its end.
        # The tag covers the data and the header, so neither can be changed.
        sealed = AESGCM(key).encrypt(nonce, data, Codec.canonical(header))
        metrics['cipher_ms'] = watch.elapsed_ms()
        ciphertext = sealed[:-cls.TAG_BYTES]
        tag = sealed[-cls.TAG_BYTES:]
        return {'magic': Package.MAGIC, 'header': header, 'ciphertext': Codec.b64(ciphertext),
                'nonce': Codec.b64(nonce), 'tag': Codec.b64(tag)}

    @staticmethod
    def open_bytes(key: bytes, package: Package, message: str) -> bytes:
        """Decrypt a package. For GCM this is also the authenticity check: a
        wrong key or any change to the package makes it fail with ``message``."""
        try:
            return AESGCM(key).decrypt(package.nonce, package.ciphertext + package.tag,
                                       package.header_bytes())
        except (InvalidTag, ValueError) as ex:
            raise CipherShareError(message) from ex

    # ------------------------------------------------------------ the engine
    def _seal(self, data, header, metrics, credentials):
        key = AesKey.parse(credentials.aes_key)
        document = self.seal_bytes(key, data, header, metrics)
        metrics['auth_ms'] = 0.0   # GCM authentication is included in cipher_ms
        return document

    def _open(self, package, metrics, credentials):
        key = AesKey.parse(credentials.aes_key)
        watch = Stopwatch()
        data = self.open_bytes(key, package, 'AES-GCM authentication failed. Wrong key or '
                                             'modified package; no output saved.')
        metrics['cipher_ms'] = watch.elapsed_ms()
        return data

    def _authenticate(self, package, credentials):
        key = AesKey.parse(credentials.aes_key)
        self.open_bytes(key, package, 'AES-GCM authentication failed.')
