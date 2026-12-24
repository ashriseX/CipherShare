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

    @classmethod
    def seal_bytes(cls, key: bytes, data: bytes, header: dict, metrics: dict) -> dict:
        """AES-256-GCM over ``data`` with the header authenticated; the package document."""
        nonce = secrets.token_bytes(cls.NONCE_BYTES)
        watch = Stopwatch()
        cipher_and_tag = AESGCM(key).encrypt(nonce, data, Codec.canonical(header))
        metrics['cipher_ms'] = watch.elapsed_ms()
        return {'magic': Package.MAGIC, 'header': header,
                'ciphertext': Codec.b64(cipher_and_tag[:-cls.TAG_BYTES]),
                'nonce': Codec.b64(nonce), 'tag': Codec.b64(cipher_and_tag[-cls.TAG_BYTES:])}

    @staticmethod
    def open_bytes(key: bytes, package: Package, message: str) -> bytes:
        """Decrypt, which for GCM is also the authenticity check."""
        try:
            return AESGCM(key).decrypt(package.nonce, package.ciphertext + package.tag,
                                       package.header_bytes())
        except (InvalidTag, ValueError) as ex:
            raise CipherShareError(message) from ex

    def _seal(self, data, text, header, metrics, credentials):
        document = self.seal_bytes(AesKey.parse(credentials.aes_key), data, header, metrics)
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
        self.open_bytes(AesKey.parse(credentials.aes_key), package, 'AES-GCM authentication failed.')
