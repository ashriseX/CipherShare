"""A bounded attack on the three-stage classical hybrid."""
from time import perf_counter

from ..ciphers.classical_cipher import ClassicalCipher
from ..ciphers.columnar_transposition_cipher import ColumnarTranspositionCipher
from ..errors import CipherShareError
from .vigenere_attack import VigenereAttack


class HybridAttack:
    """Undoes the transposition with keywords the analyst supplies, then attacks
    what is left as a Vigenère cipher.

    A package never stores the transposition keyword, so only explicitly given
    guesses are tried. Caesar followed by Vigenère collapses into a single
    EFFECTIVE Vigenère key, which is what this attack recovers.
    """

    MAX_KEYWORDS = 15

    def __init__(self, transposition_guesses, max_key_length: int = 12, budget_seconds: float = 6,
                 stop_event=None):
        self.keywords = []
        for guess in (transposition_guesses or []):
            try:
                keyword = ClassicalCipher.validate_keyword(guess, 'Attack transposition candidate')
            except CipherShareError:
                continue
            if keyword not in self.keywords:
                self.keywords.append(keyword)
        if not self.keywords:
            raise CipherShareError('Hybrid attack needs at least one candidate transposition keyword.')
        self.max_key_length = max_key_length
        self.budget_seconds = budget_seconds
        self.stop_event = stop_event

    def candidates(self, ciphertext: str):
        """Return (ranked candidates, keys tried, key-length estimates of the last keyword)."""
        start = perf_counter()
        candidates, attempts, lengths = [], 0, []
        for keyword in self.keywords[:self.MAX_KEYWORDS]:
            if (self.stop_event and self.stop_event.is_set()) or perf_counter() - start > self.budget_seconds:
                break
            intermediate = ColumnarTranspositionCipher(keyword).decrypt(ciphertext)
            remaining = max(.25, self.budget_seconds - (perf_counter() - start))
            try:
                found, tries, lengths = VigenereAttack(self.max_key_length, remaining,
                                                       self.stop_event).candidates(intermediate)
            except CipherShareError:
                continue
            attempts += tries
            for candidate in found[:4]:
                candidates.append({'key': f'Transposition={keyword} | effective Vigenère={candidate["key"]}',
                                   'plain': candidate['plain'], 'score': candidate['score'],
                                   'ioc': candidate.get('ioc', 0)})
        return sorted(candidates, key=lambda c: c['score'])[:10], attempts, lengths
