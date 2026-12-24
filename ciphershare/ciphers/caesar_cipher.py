"""Caesar cipher."""
import re

from ..errors import CipherShareError
from .classical_cipher import ClassicalCipher


class CaesarCipher(ClassicalCipher):
    """Shifts every English letter by the same amount (0 to 25)."""

    timing_key = 'caesar_ms'

    def __init__(self, shift):
        self.shift = self.validate_shift(shift)

    @staticmethod
    def validate_shift(shift) -> int:
        message = 'Caesar shift must be an integer from 0 to 25.'
        if isinstance(shift, bool) or not re.fullmatch(r'\d{1,2}', str(shift).strip()):
            raise CipherShareError(message)
        number = int(shift)
        if not 0 <= number <= 25:
            raise CipherShareError(message)
        return number

    def encrypt(self, text: str) -> str:
        return self._shifted(text, self.shift)

    def decrypt(self, text: str) -> str:
        return self._shifted(text, -self.shift)

    def _shifted(self, text: str, delta: int) -> str:
        shift_letter = self.shift_letter
        return ''.join(shift_letter(c, delta) for c in text)
