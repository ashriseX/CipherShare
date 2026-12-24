"""Columnar transposition cipher."""
from .classical_cipher import ClassicalCipher


class ColumnarTranspositionCipher(ClassicalCipher):
    """Writes the text in rows under a keyword and reads it out column by column,
    taking the columns in the alphabetical order of the keyword's letters.

    It moves characters without changing them, so letter counts stay the same.
    """

    timing_key = 'transposition_ms'

    def __init__(self, keyword):
        self.keyword = self.validate_keyword(keyword, 'Transposition keyword')

    def column_order(self):
        keyword = self.keyword
        return sorted(range(len(keyword)), key=lambda i: (keyword[i], i))

    def encrypt(self, text: str) -> str:
        count = len(self.keyword)
        return ''.join(text[column::count] for column in self.column_order())

    def decrypt(self, text: str) -> str:
        count = len(self.keyword)
        full_rows, extra = divmod(len(text), count)
        lengths = [full_rows + (i < extra) for i in range(count)]
        columns = [''] * count
        start = 0
        for column in self.column_order():
            length = lengths[column]
            columns[column] = text[start:start + length]
            start += length
        rows = full_rows + (extra > 0)
        return ''.join(columns[c][row] for row in range(rows) for c in range(count)
                       if row < len(columns[c]))
