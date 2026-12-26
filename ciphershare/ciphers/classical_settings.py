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

    shift: object = 3               # a number, or the text the user typed
    vigenere: str = 'SECURE'
    transposition: str = 'CIPHER'

    # which algorithms use which cipher
    USES_CAESAR = (Algorithm.HYBRID, Algorithm.CAESAR)
    USES_VIGENERE = (Algorithm.HYBRID, Algorithm.VIGENERE)
    USES_TRANSPOSITION = (Algorithm.HYBRID,)

    @classmethod
    def random(cls) -> 'ClassicalSettings':
        letters = string.ascii_uppercase
        return cls(shift=secrets.randbelow(25) + 1,
                   vigenere=''.join(secrets.choice(letters) for _ in range(6)),
                   transposition=''.join(secrets.choice(letters) for _ in range(6)))

    def validated_for(self, algorithm) -> 'ClassicalSettings':
        """These settings with every value the algorithm uses checked and tidied."""
        shift, vigenere, transposition = self.shift, self.vigenere, self.transposition
        if algorithm in self.USES_CAESAR:
            shift = CaesarCipher.validate_shift(shift)
        if algorithm in self.USES_VIGENERE:
            vigenere = ClassicalCipher.validate_keyword(vigenere, 'Vigenère keyword')
        if algorithm in self.USES_TRANSPOSITION:
            transposition = ClassicalCipher.validate_keyword(transposition, 'Transposition keyword')
        return ClassicalSettings(shift, vigenere, transposition)

    def chain_for(self, algorithm) -> CipherChain:
        """The cipher stages of an algorithm, in encryption order."""
        stages = []
        if algorithm in self.USES_CAESAR:
            stages.append(CaesarCipher(self.shift))
        if algorithm in self.USES_VIGENERE:
            stages.append(VigenereCipher(self.vigenere))
        if algorithm in self.USES_TRANSPOSITION:
            stages.append(ColumnarTranspositionCipher(self.transposition))
        return CipherChain(stages)

    def sealed_form(self, algorithm) -> dict:
        """What is stored (encrypted) in a package: only the values in use."""
        form = {'shift': 0, 'vigenere': '', 'transposition': ''}
        if algorithm in self.USES_CAESAR:
            form['shift'] = self.shift
        if algorithm in self.USES_VIGENERE:
            form['vigenere'] = self.vigenere
        if algorithm in self.USES_TRANSPOSITION:
            form['transposition'] = self.transposition
        return form

    @classmethod
    def from_sealed_form(cls, algorithm, form: dict) -> 'ClassicalSettings':
        """The settings read back out of a package, checked again."""
        shift, vigenere, transposition = 0, 'A', 'A'     # harmless values for ciphers not in use
        if algorithm in cls.USES_CAESAR:
            shift = CaesarCipher.validate_shift(form['shift'])
        if algorithm in cls.USES_VIGENERE:
            vigenere = ClassicalCipher.validate_keyword(form['vigenere'])
        if algorithm in cls.USES_TRANSPOSITION:
            transposition = ClassicalCipher.validate_keyword(form['transposition'])
        return cls(shift, vigenere, transposition)
