"""The engines this program offers."""
from ..algorithm import Algorithm
from ..errors import CipherShareError
from ..packages.package import Package
from .aes_gcm_engine import AesGcmEngine
from .classical_engine import ClassicalEngine
from .engine import Engine
from .post_quantum_engine import PostQuantumEngine


class EngineRegistry:
    """Finds the engine for an algorithm name or for a package."""

    def __init__(self):
        engines = [PostQuantumEngine(Algorithm.PQ_X25519_MLKEM), PostQuantumEngine(Algorithm.PQ_MLKEM),
                   AesGcmEngine(), ClassicalEngine(Algorithm.HYBRID),
                   ClassicalEngine(Algorithm.CAESAR), ClassicalEngine(Algorithm.VIGENERE)]
        self._engines = {engine.algorithm: engine for engine in engines}

    def get(self, algorithm) -> Engine:
        try:
            return self._engines[algorithm]
        except (KeyError, TypeError):
            raise CipherShareError('Unsupported encryption method.') from None

    def for_package(self, package: Package) -> Engine:
        return self.get(package.algorithm)

    def all(self) -> list:
        """Every engine, strongest first."""
        return list(self._engines.values())

    def available(self) -> list:
        return [engine for engine in self._engines.values() if engine.available]
