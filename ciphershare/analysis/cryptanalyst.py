"""Runs an attack and reports honestly what it did and did not establish."""
from time import perf_counter

from ..algorithm import Algorithm
from ..errors import CipherShareError
from .caesar_attack import CaesarAttack
from .hybrid_attack import HybridAttack
from .vigenere_attack import VigenereAttack


class Cryptanalyst:
    """The attack laboratory. For authorized test ciphertext only.

    A readable candidate is not proof of recovery: only comparing with the
    known original (the ``baseline``) establishes that the plaintext was found.
    """

    METHODS = (Algorithm.CAESAR, Algorithm.VIGENERE, Algorithm.HYBRID)
    MAX_BUDGET_SECONDS = 45

    def attack(self, ciphertext: str, method: str, *, baseline=None, transposition_guesses=None,
               max_key_length: int = 12, budget_seconds: float = 6, stop_event=None) -> dict:
        if not isinstance(ciphertext, str):
            raise CipherShareError('Attack input must be text.')
        if method not in self.METHODS:
            raise CipherShareError('Only Caesar, Vigenère and bounded Hybrid attacks are supported.')
        start = perf_counter()
        budget_seconds = max(1, min(float(budget_seconds), self.MAX_BUDGET_SECONDS))
        report = {'method': method, 'status': 'candidate only', 'attempts': 0, 'seconds': 0,
                  'candidates': [], 'key_lengths': [], 'budget_seconds': budget_seconds}
        if method == Algorithm.CAESAR:
            report['candidates'] = CaesarAttack().candidates(ciphertext)[:8]
            report['attempts'] = CaesarAttack.ATTEMPTS
        elif method == Algorithm.VIGENERE:
            found, tries, lengths = VigenereAttack(max_key_length, budget_seconds,
                                                   stop_event).candidates(ciphertext)
            report.update(candidates=found, attempts=tries, key_lengths=lengths)
        else:
            found, tries, lengths = HybridAttack(transposition_guesses, max_key_length, budget_seconds,
                                                 stop_event).candidates(ciphertext)
            report.update(candidates=found, attempts=tries, key_lengths=lengths)
        report['seconds'] = perf_counter() - start
        if baseline is not None:
            # Only ground truth (not language scoring) establishes actual recovery.
            matches = [c for c in report['candidates'] if c['plain'] == baseline]
            report['exact_plaintext'] = bool(matches)
            report['status'] = 'exact plaintext recovered' if matches else 'not recovered within budget'
        elif report['candidates']:
            report['status'] = 'unverified candidate'
        else:
            report['status'] = 'cancelled/timeout/no candidates'
        report['timed_out'] = report['seconds'] >= budget_seconds
        report['cancelled'] = bool(stop_event and stop_event.is_set())
        return report
