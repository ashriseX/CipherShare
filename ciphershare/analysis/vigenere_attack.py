"""Breaking the Vigenère cipher."""
import statistics
from time import perf_counter

from ..ciphers.caesar_cipher import CaesarCipher
from ..ciphers.vigenere_cipher import VigenereCipher
from ..errors import CipherShareError
from .text_statistics import TextStatistics


class VigenereAttack:
    """Estimates the key length from the index of coincidence, then solves each
    key letter as a Caesar cipher by comparing its column with English."""

    MIN_LETTERS = 15
    SAMPLE_CHARS = 30000

    def __init__(self, max_key_length: int = 12, limit_seconds: float = 6, stop_event=None):
        self.max_key_length = max_key_length
        self.limit_seconds = limit_seconds
        self.stop_event = stop_event

    def estimate_key_lengths(self, text: str) -> list:
        """(length, average column IoC) pairs, most likely length first."""
        letters = TextStatistics.ascii_letters(text)
        if len(letters) < self.MIN_LETTERS:
            raise CipherShareError('At least 15 English letters are required for meaningful Vigenère analysis.')
        upper = min(self.max_key_length, max(1, len(letters) // 8))
        lengths = []
        for k in range(1, upper + 1):
            groups = [letters[i::k] for i in range(k)]
            average_ioc = statistics.mean(TextStatistics.index_of_coincidence(group) for group in groups)
            lengths.append((k, average_ioc))
        # Only an IoC BELOW the English value counts against a length: columns at
        # the true length (and its multiples) often score above .066, and treating
        # that as "far from English" would rank a wrong, shorter length first.
        return sorted(lengths, key=lambda x: (max(0.0, TextStatistics.ENGLISH_IOC - x[1]) + x[0] * .0007))

    @staticmethod
    def estimated_keys(text: str, key_length: int):
        """Yield (key, column chi-squared sum) for candidate keys of one length:
        the best letter in every position, then each single second-best swap."""
        letters = TextStatistics.ascii_letters(text)
        per_position = []
        for position in range(key_length):
            group = letters[position::key_length]
            ranked = sorted((TextStatistics.chi_squared(CaesarCipher(shift).decrypt(group)), shift)
                            for shift in range(26))
            per_position.append(ranked[:2])
        best = [ranked[0] for ranked in per_position]
        options = [best]
        for i in range(len(best)):
            alternative = best[:]
            alternative[i] = per_position[i][1]
            options.append(alternative)
        seen = set()
        for option in options:
            key = ''.join(TextStatistics.LETTERS[shift] for _, shift in option)
            if key not in seen:
                seen.add(key)
                yield key, sum(chi for chi, _ in option)

    def candidates(self, ciphertext: str):
        """Return (ranked candidates, keys tried, key-length estimates)."""
        start = perf_counter()
        if len(TextStatistics.ascii_letters(ciphertext)) < self.MIN_LETTERS:
            raise CipherShareError('Vigenère attack requires at least 15 English letters.')
        sample = ciphertext[:self.SAMPLE_CHARS]
        lengths = self.estimate_key_lengths(sample)
        answers = []
        for key_length, ioc in lengths:
            if self.stop_event and self.stop_event.is_set():
                break
            if perf_counter() - start > self.limit_seconds:
                break
            for key, column_chi in self.estimated_keys(sample, key_length):
                candidate = VigenereCipher(key).decrypt(sample)
                # Rank on the per-column chi-squared. Chi-squared of the whole text only
                # sees the pooled letter counts, so a key with one wrong letter could
                # beat the true key and push it out of the reported candidates.
                score = TextStatistics.quality_score(candidate, chi=column_chi) + key_length * .09
                answers.append({'key': key, 'score': score, 'ioc': ioc})
        answers.sort(key=lambda answer: answer['score'])
        candidates = [{**answer, 'plain': VigenereCipher(answer['key']).decrypt(ciphertext)}
                      for answer in answers[:10]]
        return candidates, len(answers), lengths
