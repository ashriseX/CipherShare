"""Timing comparison of the engines on the same input."""
import statistics

from ..algorithm import Algorithm
from ..ciphers.classical_settings import ClassicalSettings
from ..engines.credentials import Credentials
from ..engines.engine_registry import EngineRegistry
from ..errors import CipherShareError
from ..keys.aes_key import AesKey
from ..keys.hmac_key import HmacKey
from ..keys.key_pair import KeyPair
from ..keys.post_quantum_support import PostQuantumSupport
from .text_statistics import TextStatistics


class Benchmark:
    """Encrypts and decrypts one text with each engine several times and reports
    medians. Everything happens in memory with throwaway keys; file reading and
    writing are not part of the measurement."""

    MAX_REPEAT = 50

    def __init__(self, registry: EngineRegistry = None):
        self.registry = registry or EngineRegistry()

    def algorithms(self) -> tuple:
        """Engines compared: the classical hybrid, AES, and the post-quantum
        ones whenever this install has ML-KEM."""
        return (Algorithm.HYBRID, Algorithm.AES) + (
            Algorithm.POST_QUANTUM if PostQuantumSupport.available else ())

    def run(self, data: bytes, repeat: int = 10, progress=None, cancel_event=None) -> dict:
        if type(repeat) is not int or not 1 <= repeat <= self.MAX_REPEAT:
            raise CipherShareError('Benchmark repetitions must be 1–50.')
        try:
            source = data.decode('utf-8')
        except UnicodeDecodeError as ex:
            raise CipherShareError('The benchmark needs a UTF-8 text file, so that every engine can run on it.') from ex
        key_pair = KeyPair.generate('Benchmark') if PostQuantumSupport.available else None
        credentials = Credentials(hmac_key=HmacKey.generate(), aes_key=AesKey.generate(),
                                  settings=ClassicalSettings.random(), recipient=key_pair,
                                  private_key=key_pair)
        algorithms = self.algorithms()
        total, current = repeat * len(algorithms), 0
        results = {}
        for algorithm in algorithms:
            engine = self.registry.get(algorithm)
            observations, stage_times, package = [], [], None
            for _ in range(repeat):
                if cancel_event and cancel_event.is_set():
                    raise CipherShareError('Benchmark cancelled.')
                package, e = engine.encrypt(data, 'benchmark.txt', credentials)
                recovered, d = engine.decrypt(package, credentials)
                if recovered != data:
                    raise CipherShareError('Benchmark self-test failed: recovered bytes differ.')
                stage_times.append(e)
                observations.append({
                    'encrypt_ms': e['cipher_ms'], 'decrypt_ms': d['cipher_ms'],
                    'hmac_generate_ms': e['auth_ms'], 'hmac_verify_ms': d['auth_ms'],
                    'key_wrap_ms': e.get('key_wrap_ms', 0.0), 'key_unlock_ms': d.get('key_unlock_ms', 0.0),
                    'package_bytes': len(package.to_bytes())})
                current += 1
                if progress:
                    progress(current, total)
            cipher_bytes = package.ciphertext
            median = lambda name: statistics.median(o[name] for o in observations)   # noqa: E731
            results[algorithm] = {
                'label': engine.label, 'repeat': repeat, 'observations': observations,
                'encrypt_median_ms': median('encrypt_ms'),
                'encrypt_min_ms': min(o['encrypt_ms'] for o in observations),
                'encrypt_max_ms': max(o['encrypt_ms'] for o in observations),
                'decrypt_median_ms': median('decrypt_ms'),
                'decrypt_min_ms': min(o['decrypt_ms'] for o in observations),
                'decrypt_max_ms': max(o['decrypt_ms'] for o in observations),
                'authentication_median_ms': statistics.median(
                    o['hmac_generate_ms'] + o['hmac_verify_ms'] for o in observations),
                # Protecting / recovering the key material: sealed classical settings,
                # or ML-KEM (+ X25519) encapsulation for the post-quantum engines.
                'key_wrap_median_ms': median('key_wrap_ms'),
                'key_unlock_median_ms': median('key_unlock_ms'),
                'package_bytes': median('package_bytes'),
                'ciphertext_entropy': TextStatistics.shannon_entropy_bytes(cipher_bytes),
                'source_entropy': TextStatistics.shannon_entropy_bytes(data),
                'freq': (TextStatistics.letter_distribution(cipher_bytes.decode('utf-8'))
                         if algorithm == Algorithm.HYBRID else None),
                'input_freq': TextStatistics.letter_distribution(source),
                'individual': {name: statistics.median(e[name] for e in stage_times)
                               for name in ('caesar_ms', 'vigenere_ms', 'transposition_ms')},
            }
        return results
