"""The descriptive part of a package."""
from pathlib import Path

from ..algorithm import Algorithm
from ..limits import Limits
from ..stopwatch import Stopwatch


class PackageHeader:
    """Builds the header every package starts from. Engines add their own
    fields (sealed settings, key-encapsulation block) before authenticating it."""

    BASE_VERSION = 1   # AES packages; classical ones become 2, post-quantum ones 3
    NOTES = {
        Algorithm.AES: 'AES-256-GCM authenticated encryption',
        Algorithm.PQ_MLKEM: 'ML-KEM-768 key encapsulation with AES-256-GCM',
        Algorithm.PQ_X25519_MLKEM: 'ML-KEM-768 + X25519 key encapsulation with AES-256-GCM',
    }

    @classmethod
    def create(cls, algorithm: str, filename, data: bytes) -> dict:
        # Only the file's base name is kept; users should avoid sensitive file names.
        name = Path(str(filename)).name[:Limits.MAX_NAME_CHARS] or 'recovered.txt'
        return {
            'version': cls.BASE_VERSION, 'algorithm': algorithm,
            'encoding': 'binary' if algorithm in Algorithm.POST_QUANTUM else 'utf-8',
            'original_name': name, 'original_bytes': len(data),
            'created_utc': Stopwatch.utc_now(),
            'notes': cls.NOTES.get(algorithm, 'Educational classical encryption'),
        }
