"""Vigenère cipher."""
from .classical_cipher import ClassicalCipher


class VigenereCipher(ClassicalCipher):
    """A Caesar shift that changes with each letter of a keyword.

    Only English letters use up keyword letters; other characters pass through.
    """

    timing_key = 'vigenere_ms'

    def __init__(self, keyword):
        self.keyword = self.validate_keyword(keyword, 'Vigenère keyword')

    def encrypt(self, text: str) -> str:
        return self._transform(text, 1)

    def decrypt(self, text: str) -> str:
        return self._transform(text, -1)

    def _transform(self, text: str, direction: int) -> str:
        shifts = [(ord(c) - 65) * direction for c in self.keyword]
        shift_letter = self.shift_letter
        out = []
        i = 0
        for c in text:
            if ('A' <= c <= 'Z') or ('a' <= c <= 'z'):
                out.append(shift_letter(c, shifts[i % len(shifts)]))
                i += 1
            else:
                out.append(c)
        return ''.join(out)
