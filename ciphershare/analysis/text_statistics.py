"""Measurements on text that the attacks and the charts are built on."""
from collections import Counter
import math


class TextStatistics:
    """Letter counts, entropy and how closely a text resembles English."""

    LETTERS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'
    # Relative frequency of A..Z in English text.
    ENGLISH = [.082, .015, .028, .043, .127, .022, .020, .061, .070, .0015,
               .0077, .040, .024, .067, .075, .019, .00095, .060, .063, .091,
               .028, .0098, .024, .0015, .020, .00074]
    ENGLISH_IOC = .066
    COMMON_WORDS = [' THE ', ' AND ', ' OF ', ' TO ', ' IN ', ' THAT ', ' IS ', ' FOR ',
                    ' WITH ', ' ON ', ' THIS ', ' YOU ', ' FROM ', ' HAVE ', ' ARE ']
    COMMON_QUADGRAMS = ('TION', 'THER', 'THAT', 'WITH', 'MENT', 'HERE', 'OULD', 'IGHT', 'ATIO', 'EVER')
    SCORE_SAMPLE_CHARS = 12000

    @staticmethod
    def ascii_letters(text: str) -> str:
        """The English letters of a text, upper-cased, everything else dropped."""
        return ''.join(c.upper() for c in text if ('A' <= c <= 'Z') or ('a' <= c <= 'z'))

    @classmethod
    def letter_distribution(cls, text: str) -> dict:
        """For each letter A to Z: how often it occurs, as a count and as a percentage."""
        counts = Counter(cls.ascii_letters(text))
        total = sum(counts.values())
        distribution = {}
        for letter in cls.LETTERS:
            count = counts.get(letter, 0)
            distribution[letter] = {'count': count, 'percent': 100 * count / total if total else 0}
        return distribution

    @staticmethod
    def shannon_entropy_bytes(data: bytes) -> float:
        """Bits per byte, 0 to 8. Descriptive only: high entropy is not proof of security."""
        if not data:
            return 0.0
        terms = []
        for count in Counter(data).values():
            share = count / len(data)           # how often this byte value occurs
            terms.append(share * math.log2(share))
        return -sum(terms)

    @classmethod
    def index_of_coincidence(cls, text: str) -> float:
        """Chance that two letters picked from the text are equal (about .066 for English)."""
        counts = Counter(cls.ascii_letters(text))
        n = sum(counts.values())
        if n <= 1:
            return 0.0
        return sum(count * (count - 1) for count in counts.values()) / (n * (n - 1))

    @classmethod
    def chi_squared(cls, letters: str) -> float:
        """Distance between a text's letter counts and English; lower is closer."""
        n = len(letters)
        if n == 0:
            return float('inf')
        counts = Counter(letters)
        terms = []
        for letter, share in zip(cls.LETTERS, cls.ENGLISH):
            expected = n * share                # how often English would have this letter
            terms.append((counts.get(letter, 0) - expected) ** 2 / expected)
        return sum(terms)

    @classmethod
    def quality_score(cls, text: str, chi=None) -> float:
        """How English a candidate plaintext looks; lower is better. A heuristic:
        never treat a candidate as verified without the known original.

        ``chi`` lets a caller supply its own chi-squared figure (the Vigenère
        attack passes the per-column sum); by default the whole text is measured.
        """
        sample = text[:cls.SCORE_SAMPLE_CHARS]
        letters = cls.ascii_letters(sample)
        if not letters:
            return float('inf')
        sample = sample.upper()
        common_words = sum(sample.count(word) for word in cls.COMMON_WORDS)
        common_quadgrams = sum(sample.count(quadgram) for quadgram in cls.COMMON_QUADGRAMS)
        if chi is None:
            chi = cls.chi_squared(letters)
        per_hundred = max(1, len(letters) / 100)
        # English-looking letter counts and coincidence lower the score, and so
        # do common words and letter groups.
        return (chi + 14 * abs(cls.index_of_coincidence(letters) - cls.ENGLISH_IOC)
                - 5 * common_words / per_hundred - .8 * common_quadgrams / per_hundred)
