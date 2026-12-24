"""Several classical ciphers applied one after another."""
from ..stopwatch import Stopwatch


class CipherChain:
    """Runs its stages in order to encrypt and in reverse order to decrypt,
    timing each stage for the comparison laboratory."""

    STAGE_TIMINGS = ('caesar_ms', 'vigenere_ms', 'transposition_ms')

    def __init__(self, stages):
        self.stages = tuple(stages)

    def encrypt(self, text: str):
        """Return (ciphertext, time taken by each stage)."""
        return self._run(text, self.stages, 'encrypt')

    def decrypt(self, text: str):
        """Return (plaintext, time taken by each stage)."""
        return self._run(text, reversed(self.stages), 'decrypt')

    def _run(self, text, stages, operation):
        timings = dict.fromkeys(self.STAGE_TIMINGS, 0.0)
        for stage in stages:
            watch = Stopwatch()
            text = getattr(stage, operation)(text)
            timings[stage.timing_key] = watch.elapsed_ms()
        return text, timings
