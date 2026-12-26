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
    def shift_letter(letter: str, shift: int) -> str:
        """Move one English letter ``shift`` places along the alphabet, going
        round from Z to A; anything else is returned unchanged."""
        if 'A' <= letter <= 'Z':
            first = ord('A')
        elif 'a' <= letter <= 'z':
            first = ord('a')
        else:
            return letter
        position = (ord(letter) - first + shift) % 26
        return chr(first + position)

    @staticmethod
    def validate_keyword(key, label: str = 'Keyword') -> str:
        """The keyword in capitals, which must be 1 to 64 English letters."""
        if not isinstance(key, str):
            key = ''
        key = key.strip().upper()
        if not re.fullmatch(r'[A-Z]{1,64}', key):
            raise CipherShareError(f'{label} must contain 1–64 English letters (A–Z) only.')
        return key
