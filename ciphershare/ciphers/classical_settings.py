"""The three values a sender chooses for the classical ciphers."""
from dataclasses import dataclass
import secrets
import string

from ..algorithm import Algorithm
from .caesar_cipher import CaesarCipher
from .cipher_chain import CipherChain
from .classical_cipher import ClassicalCipher
from .columnar_transposition_cipher import ColumnarTranspositionCipher
from .vigenere_cipher import VigenereCipher


@dataclass(frozen=True)
class ClassicalSettings:
    """Caesar shift, Vigenère keyword and transposition keyword.

    Which of the three an engine uses depends on its algorithm: the hybrid uses
    all of them, Caesar and Vigenère use one each.
    """

    shift: object = 3
    vigenere: str = 'SECURE'
    transposition: str = 'CIPHER'

    @classmethod
    def random(cls) -> 'ClassicalSettings':
        letters = string.ascii_uppercase
        return cls(shift=secrets.randbelow(25) + 1,
                   vigenere=''.join(secrets.choice(letters) for _ in range(6)),
                   transposition=''.join(secrets.choice(letters) for _ in range(6)))

    @staticmethod
    def _uses(algorithm):
        """(uses Caesar, uses Vigenère, uses transposition) for an algorithm."""
        return (algorithm in (Algorithm.HYBRID, Algorithm.CAESAR),
                algorithm in (Algorithm.HYBRID, Algorithm.VIGENERE),
                algorithm == Algorithm.HYBRID)

    def validated_for(self, algorithm) -> 'ClassicalSettings':
        """These settings with every value the algorithm uses checked and tidied."""
        caesar, vigenere, transposition = self._uses(algorithm)
        return ClassicalSettings(
            shift=CaesarCipher.validate_shift(self.shift) if caesar else self.shift,
            vigenere=(ClassicalCipher.validate_keyword(self.vigenere, 'Vigenère keyword')
                      if vigenere else self.vigenere),
            transposition=(ClassicalCipher.validate_keyword(self.transposition, 'Transposition keyword')
                           if transposition else self.transposition))

    def chain_for(self, algorithm) -> CipherChain:
        """The cipher stages of an algorithm, in encryption order."""
        caesar, vigenere, transposition = self._uses(algorithm)
        stages = []
        if caesar:
            stages.append(CaesarCipher(self.shift))
        if vigenere:
            stages.append(VigenereCipher(self.vigenere))
        if transposition:
            stages.append(ColumnarTranspositionCipher(self.transposition))
        return CipherChain(stages)

    def sealed_form(self, algorithm) -> dict:
        """What is stored (encrypted) in a package: only the values in use."""
        caesar, vigenere, transposition = self._uses(algorithm)
        return {'shift': self.shift if caesar else 0,
                'vigenere': self.vigenere if vigenere else '',
                'transposition': self.transposition if transposition else ''}

    @classmethod
    def from_sealed_form(cls, algorithm, settings: dict) -> 'ClassicalSettings':
        caesar, vigenere, transposition = cls._uses(algorithm)
        return cls(
            shift=CaesarCipher.validate_shift(settings['shift']) if caesar else 0,
            vigenere=ClassicalCipher.validate_keyword(settings['vigenere']) if vigenere else 'A',
            transposition=(ClassicalCipher.validate_keyword(settings['transposition'])
                           if transposition else 'A'))
