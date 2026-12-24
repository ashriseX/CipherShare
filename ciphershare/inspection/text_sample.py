"""Reading the start of a file as text."""
import codecs


class TextSample:
    """The first part of a file as text, or nothing if the file is not text."""

    LIMIT = 2 * 1024 * 1024
    TEXT_CONTROLS = frozenset(b'\t\n\r\f\x1b')

    @classmethod
    def read(cls, data: bytes, limit: int = None):
        """Text of at most ``limit`` bytes of ``data``, or None for binary content."""
        sample = data[:cls.LIMIT if limit is None else limit]
        if not sample:
            return ''
        for mark, encoding in ((codecs.BOM_UTF8, 'utf-8'), (codecs.BOM_UTF16_LE, 'utf-16-le'),
                               (codecs.BOM_UTF16_BE, 'utf-16-be')):
            if sample.startswith(mark):
                try:
                    return codecs.getincrementaldecoder(encoding)().decode(sample[len(mark):], final=False)
                except UnicodeDecodeError:
                    return None
        if b'\x00' in sample:
            return None
        strange = sum(1 for byte in sample[:65536] if byte < 32 and byte not in cls.TEXT_CONTROLS)
        if strange > max(2, len(sample[:65536]) // 200):
            return None
        try:
            return codecs.getincrementaldecoder('utf-8')().decode(sample, final=False)
        except UnicodeDecodeError:
            pass
        # Older scripts are often in a Windows code page: mostly ASCII with a few high bytes.
        high = sum(1 for byte in sample[:65536] if byte >= 128)
        if high <= len(sample[:65536]) // 10:
            return sample.decode('latin-1')
        return None
