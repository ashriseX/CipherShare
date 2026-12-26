"""Vigenère cipher."""
from .classical_cipher import ClassicalCipher


class VigenereCipher(ClassicalCipher):
    """A Caesar shift that changes with each letter of a keyword: A shifts by
    0, B by 1, and so on, and the keyword repeats for as long as the text.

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
        """``direction`` is 1 to encrypt and -1 to decrypt (shift back)."""
        shifts = [(ord(letter) - ord('A')) * direction for letter in self.keyword]
        out = []
        used = 0        # how many keyword letters have been used so far
        for character in text:
            if character.isascii() and character.isalpha():
                out.append(self.shift_letter(character, shifts[used % len(shifts)]))
                used += 1
            else:
                out.append(character)
        return ''.join(out)
