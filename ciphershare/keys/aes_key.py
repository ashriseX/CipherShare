"""The shared key of the AES-256-GCM engine."""
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ..codec import Codec
from ..errors import CipherShareError


class AesKey:
    """A 256-bit key, exchanged as base64 text over a separate trusted channel."""

    MESSAGE = 'AES-256 key must be a base64-encoded 32-byte key.'

    @staticmethod
    def generate() -> str:
        return Codec.b64(AESGCM.generate_key(bit_length=256))

    @classmethod
    def parse(cls, text) -> bytes:
        # A mistyped key gets the same plain message whether it is too short,
        # too long or not base64 at all.
        if not isinstance(text, str):
            raise CipherShareError(cls.MESSAGE)
        try:
            key = Codec.unb64(text.strip())
        except CipherShareError:
            raise CipherShareError(cls.MESSAGE) from None
        if len(key) != 32:
            raise CipherShareError(cls.MESSAGE)
        return key
