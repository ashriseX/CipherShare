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
        timings = dict.fromkeys(self.STAGE_TIMINGS, 0.0)
        for stage in self.stages:
            watch = Stopwatch()
            text = stage.encrypt(text)
            timings[stage.timing_key] = watch.elapsed_ms()
        return text, timings

    def decrypt(self, text: str):
        """Return (plaintext, time taken by each stage)."""
        timings = dict.fromkeys(self.STAGE_TIMINGS, 0.0)
        for stage in reversed(self.stages):     # undo the last stage first
            watch = Stopwatch()
            text = stage.decrypt(text)
            timings[stage.timing_key] = watch.elapsed_ms()
        return text, timings
