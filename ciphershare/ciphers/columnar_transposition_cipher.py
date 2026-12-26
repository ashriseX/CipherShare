"""Columnar transposition cipher."""
from .classical_cipher import ClassicalCipher


class ColumnarTranspositionCipher(ClassicalCipher):
    """Writes the text in rows under a keyword and reads it out column by column,
    taking the columns in the alphabetical order of the keyword's letters.

    With the keyword CAB and the text HELLOWORLD:

        C A B        column A (2nd) is read first:  E O R
        H E L        column B (3rd) next:           L W L
        L O W        column C (1st) last:           H L O D
        O R L
        D            ciphertext: EORLWLHLOD

    It moves characters without changing them, so letter counts stay the same.
    """

    timing_key = 'transposition_ms'

    def __init__(self, keyword):
        self.keyword = self.validate_keyword(keyword, 'Transposition keyword')

    def column_order(self) -> list:
        """The column numbers in the order they are read out: by keyword
        letter, and from left to right where a letter repeats."""
        letters = sorted((letter, column) for column, letter in enumerate(self.keyword))
        return [column for letter, column in letters]

    def encrypt(self, text: str) -> str:
        count = len(self.keyword)
        # text[column::count] is every count-th character from ``column`` on:
        # exactly the characters that stand in that column.
        return ''.join(text[column::count] for column in self.column_order())

    def decrypt(self, text: str) -> str:
        count = len(self.keyword)
        full_rows, extra = divmod(len(text), count)
        # 1. Cut the ciphertext back into its columns. The last row may be
        #    short, so the first ``extra`` columns are one character longer.
        columns = [''] * count
        start = 0
        for column in self.column_order():
            length = full_rows + 1 if column < extra else full_rows
            columns[column] = text[start:start + length]
            start += length
        # 2. Read the columns row by row.
        out = []
        for row in range(full_rows + 1):
            for column in columns:
                if row < len(column):
                    out.append(column[row])
        return ''.join(out)
