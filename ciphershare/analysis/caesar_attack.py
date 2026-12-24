"""Breaking the Caesar cipher."""
from ..ciphers.caesar_cipher import CaesarCipher
from .text_statistics import TextStatistics


class CaesarAttack:
    """Tries all 26 shifts and ranks the results by how English they look."""

    ATTEMPTS = 26

    def candidates(self, ciphertext: str) -> list:
        options = []
        for shift in range(self.ATTEMPTS):
            plain = CaesarCipher(shift).decrypt(ciphertext)
            options.append({'key': str(shift), 'plain': plain,
                            'score': TextStatistics.quality_score(plain)})
        return sorted(options, key=lambda option: option['score'])
