"""Timing comparison of the engines on the same input."""
import statistics

from ..algorithm import Algorithm
from ..ciphers.cipher_chain import CipherChain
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
        if PostQuantumSupport.available:
            return (Algorithm.HYBRID, Algorithm.AES) + Algorithm.POST_QUANTUM
        return (Algorithm.HYBRID, Algorithm.AES)

    @staticmethod
    def _throwaway_credentials() -> Credentials:
        """Random keys for every engine, used for this benchmark only."""
        key_pair = KeyPair.generate('Benchmark') if PostQuantumSupport.available else None
        return Credentials(hmac_key=HmacKey.generate(), aes_key=AesKey.generate(),
                           settings=ClassicalSettings.random(), recipient=key_pair,
                           private_key=key_pair)

    def run(self, data: bytes, repeat: int = 10, progress=None, cancel_event=None) -> dict:
        if type(repeat) is not int or not 1 <= repeat <= self.MAX_REPEAT:
            raise CipherShareError('Benchmark repetitions must be 1–50.')
        try:
            source = data.decode('utf-8')
        except UnicodeDecodeError as ex:
            raise CipherShareError('The benchmark needs a UTF-8 text file, so that every engine can run on it.') from ex
        credentials = self._throwaway_credentials()
        algorithms = self.algorithms()
        total = repeat * len(algorithms)
        finished = 0
        results = {}
        for algorithm in algorithms:
            engine = self.registry.get(algorithm)
            rounds = []         # the measurements of every round
            stage_times = []    # for the classical hybrid: the time of each cipher stage
            package = None
            for _ in range(repeat):
                if cancel_event and cancel_event.is_set():
                    raise CipherShareError('Benchmark cancelled.')
                package, encrypting = engine.encrypt(data, 'benchmark.txt', credentials)
                recovered, decrypting = engine.decrypt(package, credentials)
                if recovered != data:
                    raise CipherShareError('Benchmark self-test failed: recovered bytes differ.')
                stage_times.append(encrypting)
                rounds.append({
                    'encrypt_ms': encrypting['cipher_ms'], 'decrypt_ms': decrypting['cipher_ms'],
                    'hmac_generate_ms': encrypting['auth_ms'], 'hmac_verify_ms': decrypting['auth_ms'],
                    'key_wrap_ms': encrypting.get('key_wrap_ms', 0.0),
                    'key_unlock_ms': decrypting.get('key_unlock_ms', 0.0),
                    'package_bytes': len(package.to_bytes())})
                finished += 1
                if progress:
                    progress(finished, total)
            results[algorithm] = self._summary(engine, rounds, stage_times, package.ciphertext, data, source)
        return results

    @staticmethod
    def _summary(engine, rounds: list, stage_times: list, cipher_bytes: bytes, data: bytes, source: str) -> dict:
        """The medians and other figures of one engine, from the measurements of its rounds."""
        def column(name):
            return [measured[name] for measured in rounds]

        encrypt = column('encrypt_ms')
        decrypt = column('decrypt_ms')
        authentication = [measured['hmac_generate_ms'] + measured['hmac_verify_ms'] for measured in rounds]
        stages = {}
        for name in CipherChain.STAGE_TIMINGS:
            stages[name] = statistics.median(times[name] for times in stage_times)
        letter_counts = None        # only the classical ciphertext is text
        if engine.algorithm == Algorithm.HYBRID:
            letter_counts = TextStatistics.letter_distribution(cipher_bytes.decode('utf-8'))
        return {
            'label': engine.label, 'repeat': len(rounds), 'observations': rounds,
            'encrypt_median_ms': statistics.median(encrypt),
            'encrypt_min_ms': min(encrypt), 'encrypt_max_ms': max(encrypt),
            'decrypt_median_ms': statistics.median(decrypt),
            'decrypt_min_ms': min(decrypt), 'decrypt_max_ms': max(decrypt),
            'authentication_median_ms': statistics.median(authentication),
            # Protecting / recovering the key material: sealed classical settings,
            # or ML-KEM (+ X25519) encapsulation for the post-quantum engines.
            'key_wrap_median_ms': statistics.median(column('key_wrap_ms')),
            'key_unlock_median_ms': statistics.median(column('key_unlock_ms')),
            'package_bytes': statistics.median(column('package_bytes')),
            'ciphertext_entropy': TextStatistics.shannon_entropy_bytes(cipher_bytes),
            'source_entropy': TextStatistics.shannon_entropy_bytes(data),
            'freq': letter_counts,
            'input_freq': TextStatistics.letter_distribution(source),
            'individual': stages,
        }
