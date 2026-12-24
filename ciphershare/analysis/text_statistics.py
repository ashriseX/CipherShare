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

    @staticmethod
    def ascii_letters(text: str) -> str:
        """The English letters of a text, upper-cased, everything else dropped."""
        return ''.join(c.upper() for c in text if ('A' <= c <= 'Z') or ('a' <= c <= 'z'))

    @classmethod
    def letter_distribution(cls, text: str) -> dict:
        counts = Counter(cls.ascii_letters(text))
        total = sum(counts.values())
        return {c: {'count': counts.get(c, 0),
                    'percent': (100 * counts.get(c, 0) / total if total else 0)}
                for c in cls.LETTERS}

    @staticmethod
    def shannon_entropy_bytes(data: bytes) -> float:
        """Bits per byte, 0 to 8. Descriptive only: high entropy is not proof of security."""
        if not data:
            return 0.0
        counts = Counter(data)
        return -sum((c / len(data)) * math.log2(c / len(data)) for c in counts.values())

    @classmethod
    def index_of_coincidence(cls, text: str) -> float:
        """Chance that two letters picked from the text are equal (about .066 for English)."""
        counts = Counter(cls.ascii_letters(text))
        n = sum(counts.values())
        return sum(c * (c - 1) for c in counts.values()) / (n * (n - 1)) if n > 1 else 0.0

    @classmethod
    def chi_squared(cls, letters: str) -> float:
        """Distance between a text's letter counts and English; lower is closer."""
        n = len(letters)
        if n == 0:
            return float('inf')
        counts = Counter(letters)
        return sum((counts.get(c, 0) - n * p) ** 2 / (n * p) for c, p in zip(cls.LETTERS, cls.ENGLISH))

    @classmethod
    def quality_score(cls, text: str, chi=None) -> float:
        """How English a candidate plaintext looks; lower is better. A heuristic:
        never treat a candidate as verified without the known original.

        ``chi`` lets a caller supply its own chi-squared figure (the Vigenère
        attack passes the per-column sum); by default the whole text is measured.
        """
        letters = cls.ascii_letters(text[:12000])
        if not letters:
            return float('inf')
        sample = text[:12000].upper()
        density = sum(sample.count(w) for w in cls.COMMON_WORDS)
        quad = sum(sample.count(w) for w in cls.COMMON_QUADGRAMS)
        if chi is None:
            chi = cls.chi_squared(letters)
        per_hundred = max(1, len(letters) / 100)
        return (chi + 14 * abs(cls.index_of_coincidence(letters) - cls.ENGLISH_IOC)
                - 5 * density / per_hundred - .8 * quad / per_hundred)
