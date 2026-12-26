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
    MAX_CANDIDATES = 10

    def __init__(self, max_key_length: int = 12, limit_seconds: float = 6, stop_event=None):
        self.max_key_length = max_key_length
        self.limit_seconds = limit_seconds
        self.stop_event = stop_event

    def estimate_key_lengths(self, text: str) -> list:
        """(length, average column IoC) pairs, most likely length first.

        With the right key length every column was shifted by one letter of
        the key, so each column still has the letter counts of English."""
        letters = TextStatistics.ascii_letters(text)
        if len(letters) < self.MIN_LETTERS:
            raise CipherShareError('At least 15 English letters are required for meaningful Vigenère analysis.')
        longest = min(self.max_key_length, max(1, len(letters) // 8))
        lengths = []
        for length in range(1, longest + 1):
            columns = [letters[start::length] for start in range(length)]
            average_ioc = statistics.mean(TextStatistics.index_of_coincidence(column) for column in columns)
            lengths.append((length, average_ioc))

        def distance_from_english(entry):
            # Only an IoC BELOW the English value counts against a length: columns at
            # the true length (and its multiples) often score above .066, and treating
            # that as "far from English" would rank a wrong, shorter length first.
            length, average_ioc = entry
            return max(0.0, TextStatistics.ENGLISH_IOC - average_ioc) + length * .0007

        return sorted(lengths, key=distance_from_english)

    @staticmethod
    def estimated_keys(text: str, key_length: int) -> list:
        """(key, column chi-squared sum) for candidate keys of one length:
        the best letter in every position, then each single second-best swap."""
        letters = TextStatistics.ascii_letters(text)
        # For every position of the key, the two shifts that make its column
        # look most like English, as (chi-squared, shift).
        best_two = []
        for position in range(key_length):
            column = letters[position::key_length]
            ranked = sorted((TextStatistics.chi_squared(CaesarCipher(shift).decrypt(column)), shift)
                            for shift in range(26))
            best_two.append(ranked[:2])
        # The most likely key, then the same key with one letter swapped for its runner-up.
        best = [pair[0] for pair in best_two]
        options = [best]
        for position in range(key_length):
            alternative = best[:]
            alternative[position] = best_two[position][1]
            options.append(alternative)
        keys = []
        seen = set()
        for option in options:
            key = ''.join(TextStatistics.LETTERS[shift] for _, shift in option)
            if key not in seen:
                seen.add(key)
                keys.append((key, sum(chi for chi, _ in option)))
        return keys

    def _out_of_time(self, start: float) -> bool:
        cancelled = self.stop_event is not None and self.stop_event.is_set()
        return cancelled or perf_counter() - start > self.limit_seconds

    def candidates(self, ciphertext: str):
        """Return (ranked candidates, keys tried, key-length estimates)."""
        start = perf_counter()
        if len(TextStatistics.ascii_letters(ciphertext)) < self.MIN_LETTERS:
            raise CipherShareError('Vigenère attack requires at least 15 English letters.')
        sample = ciphertext[:self.SAMPLE_CHARS]
        lengths = self.estimate_key_lengths(sample)
        answers = []
        for key_length, ioc in lengths:
            if self._out_of_time(start):
                break
            for key, column_chi in self.estimated_keys(sample, key_length):
                candidate = VigenereCipher(key).decrypt(sample)
                # Rank on the per-column chi-squared. Chi-squared of the whole text only
                # sees the pooled letter counts, so a key with one wrong letter could
                # beat the true key and push it out of the reported candidates.
                score = TextStatistics.quality_score(candidate, chi=column_chi) + key_length * .09
                answers.append({'key': key, 'score': score, 'ioc': ioc})
        answers.sort(key=lambda answer: answer['score'])
        candidates = []
        for answer in answers[:self.MAX_CANDIDATES]:
            plain = VigenereCipher(answer['key']).decrypt(ciphertext)
            candidates.append({'key': answer['key'], 'score': answer['score'], 'ioc': answer['ioc'],
                               'plain': plain})
        return candidates, len(answers), lengths
