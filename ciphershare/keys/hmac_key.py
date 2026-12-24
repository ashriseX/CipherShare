"""The shared secret of the classical engines."""
import secrets

from ..errors import CipherShareError


class HmacKey:
    """A 256-bit HMAC-SHA256 key, exchanged as 64 hexadecimal characters.

    It authenticates a classical package and also unlocks the cipher settings
    sealed inside it, so the receiver needs nothing else.
    """

    MESSAGE = 'Authentication key must be 64 hexadecimal characters.'

    @staticmethod
    def generate() -> str:
        return secrets.token_hex(32)

    @classmethod
    def parse(cls, text) -> bytes:
        try:
            binary = bytes.fromhex((text or '').strip())
        except (ValueError, TypeError, AttributeError) as ex:
            raise CipherShareError(cls.MESSAGE) from ex
        if len(binary) != 32:
            raise CipherShareError(cls.MESSAGE)
        return binary
