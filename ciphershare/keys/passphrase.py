"""Rules for the passphrase that seals a private key file."""
import unicodedata

from ..errors import CipherShareError


class Passphrase:
    MIN_CHARS = 8
    MAX_CHARS = 256

    @classmethod
    def to_bytes(cls, passphrase, creating: bool = False) -> bytes:
        """The bytes fed to the key-derivation function.

        ``creating`` applies the minimum length; opening an existing file does
        not, so a file made under older rules can still be opened.
        """
        if not isinstance(passphrase, str) or not passphrase:
            raise CipherShareError('Enter the passphrase for the private key.')
        if len(passphrase) > cls.MAX_CHARS:
            raise CipherShareError(f'Passphrase must contain at most {cls.MAX_CHARS} characters.')
        if creating and len(passphrase) < cls.MIN_CHARS:
            raise CipherShareError(f'Passphrase must contain at least {cls.MIN_CHARS} characters.')
        # The same passphrase typed on another keyboard or system must give the same bytes.
        return unicodedata.normalize('NFKC', passphrase).encode('utf-8')
