"""Base class of the teaching ciphers."""
from abc import ABC, abstractmethod
import re

from ..errors import CipherShareError


class ClassicalCipher(ABC):
    """One reversible text transformation.

    Classical ciphers are here for teaching and for the attack laboratory. They
    do not protect real data.
    """

    timing_key = ''   # name of this stage in timing reports, e.g. 'caesar_ms'

    @abstractmethod
    def encrypt(self, text: str) -> str:
        """Return the ciphertext of ``text``."""

    @abstractmethod
    def decrypt(self, text: str) -> str:
        """Return the plaintext of ``text``."""

    @staticmethod
    def shift_letter(ch: str, delta: int) -> str:
        """Move one English letter ``delta`` places; anything else is unchanged."""
        if 'A' <= ch <= 'Z':
            return chr((ord(ch) - 65 + delta) % 26 + 65)
        if 'a' <= ch <= 'z':
            return chr((ord(ch) - 97 + delta) % 26 + 97)
        return ch

    @staticmethod
    def validate_keyword(key, label: str = 'Keyword') -> str:
        key = (key or '').strip().upper() if isinstance(key, str) else ''
        if not re.fullmatch(r'[A-Z]{1,64}', key):
            raise CipherShareError(f'{label} must contain 1–64 English letters (A–Z) only.')
        return key
