"""The laboratories: compare the engines, attack the classical ciphers, tamper test."""
import math

from ...algorithm import Algorithm
from ...analysis.benchmark import Benchmark
from ...analysis.cryptanalyst import Cryptanalyst
from ...analysis.tamper_test import TamperTest
from ...analysis.text_statistics import TextStatistics
from ...errors import CipherShareError
from ...filename import FileName
from ...limits import Limits
from ...packages.package import Package
from .controller import Controller


class LabController(Controller):
    PREVIEW_CHARS = 400

    def routes(self):
        return {'analysis/describe': self.describe, 'attack/start': self.start_attack,
                'benchmark/start': self.start_benchmark, 'jobs/status': self.job_status,
                'jobs/cancel': self.cancel_job, 'integrity': self.integrity}

    # ------------------------------------------------------------ helpers
    BENCHMARK_FIGURES = ('encrypt_median_ms', 'encrypt_min_ms', 'encrypt_max_ms', 'decrypt_median_ms',
                         'decrypt_min_ms', 'decrypt_max_ms', 'authentication_median_ms',
                         'key_wrap_median_ms', 'key_unlock_median_ms', 'package_bytes',
                         'ciphertext_entropy')

    @staticmethod
    def _rounded(distribution: dict) -> list:
        """The percentages of A to Z from a letter distribution, for a chart."""
        return [round(distribution[letter]['percent'], 3) for letter in TextStatistics.LETTERS]

    @classmethod
    def _percents(cls, text: str) -> list:
        """How often each letter A to Z occurs in a text, in percent."""
        return cls._rounded(TextStatistics.letter_distribution(text))

    @staticmethod
    def _english_percents() -> list:
        return [round(share * 100, 3) for share in TextStatistics.ENGLISH]

    @staticmethod
    def _finite(value):
        """A score as JSON can carry it: infinity becomes None."""
        return value if isinstance(value, (int, float)) and math.isfinite(value) else None

    def _ciphertext(self, source: str):
        """(ciphertext, algorithm or None): the source is either a classical
        package or plain ciphertext text."""
        if source.lstrip().startswith('{') and f'"{Package.MAGIC}"' in source[:4096]:
            package = Package.parse(source)
            return package.ciphertext_text(), package.algorithm
        return source, None

    # ------------------------------------------------------------ attack laboratory
    def describe(self, inputs):
        """What a file dropped on the attack laboratory contains."""
        ciphertext, algorithm = self._ciphertext(inputs.text('source', limit=Limits.MAX_PACKAGE_BYTES))
        letters = TextStatistics.ascii_letters(ciphertext)
        return {'is_package': algorithm is not None, 'algorithm': algorithm,
                'characters': len(ciphertext), 'letters': len(letters),
                'ioc': TextStatistics.index_of_coincidence(letters),
                'frequencies': self._percents(ciphertext),
                'english': self._english_percents()}

    def start_attack(self, inputs):
        ciphertext, algorithm = self._ciphertext(inputs.text('source', limit=Limits.MAX_PACKAGE_BYTES))
        method = inputs.choice('method', Cryptanalyst.METHODS)
        if algorithm is not None and algorithm != method:
            raise CipherShareError(f'This package was made with {algorithm}. Choose that cipher to attack it.')
        baseline = inputs.text('baseline', limit=Limits.MAX_FILE_BYTES) if inputs.has('baseline') else None
        guesses = inputs.text_list('guesses')
        max_key_length = inputs.integer('max_key_length', 12, 2, 24)
        budget = inputs.integer('budget', 6, 1, Cryptanalyst.MAX_BUDGET_SECONDS)

        def work(job):      # runs on its own thread; the page polls for the result
            report = Cryptanalyst().attack(ciphertext, method, baseline=baseline,
                                           transposition_guesses=guesses, max_key_length=max_key_length,
                                           budget_seconds=budget, stop_event=job.cancel_event)
            self.services.log.add('attack', method, len(ciphertext.encode('utf-8')),
                                  outcome=report['status'], attempts=report['attempts'],
                                  budget_seconds=report['budget_seconds'],
                                  details=f'{len(report["candidates"])} candidates in {report["seconds"]:.2f} s')
            return self._attack_answer(report, ciphertext, baseline)

        return self.services.jobs.start('attack', work).snapshot()

    def _attack_answer(self, report: dict, ciphertext: str, baseline) -> dict:
        """An attack report in the form the page shows."""
        candidates = []
        for candidate in report['candidates']:
            candidates.append({'key': candidate['key'], 'score': self._finite(candidate['score']),
                               'preview': candidate['plain'][:self.PREVIEW_CHARS],
                               'exact': (candidate['plain'] == baseline) if baseline is not None else None})
        key_lengths = [{'length': length, 'ioc': ioc} for length, ioc in report['key_lengths'][:6]]
        return {
            'method': report['method'], 'status': report['status'], 'attempts': report['attempts'],
            'seconds': report['seconds'], 'budget_seconds': report['budget_seconds'],
            'timed_out': report['timed_out'], 'cancelled': report['cancelled'],
            'exact_plaintext': report.get('exact_plaintext'),
            'key_lengths': key_lengths,
            'candidates': candidates,
            'frequencies': {'ciphertext': self._percents(ciphertext),
                            'baseline': self._percents(baseline) if baseline is not None else None,
                            'english': self._english_percents()},
        }

    # ------------------------------------------------------------ comparison laboratory
    def start_benchmark(self, inputs):
        data = inputs.file_bytes()
        repeat = inputs.integer('repeat', 10, 1, Benchmark.MAX_REPEAT)
        benchmark = Benchmark(self.services.registry)

        def work(job):      # runs on its own thread; the page polls for the result
            job.progress(0, repeat * len(benchmark.algorithms()))
            results = benchmark.run(data, repeat, progress=job.progress, cancel_event=job.cancel_event)
            return self._benchmark_answer(results, repeat, len(data))

        return self.services.jobs.start('benchmark', work).snapshot()

    def _benchmark_answer(self, results: dict, repeat: int, file_bytes: int) -> dict:
        """Benchmark results in the form the page shows; each engine is also logged."""
        engines = []
        for algorithm, result in results.items():
            total_ms = (result['encrypt_median_ms'] + result['decrypt_median_ms']
                        + result['authentication_median_ms'] + result['key_wrap_median_ms']
                        + result['key_unlock_median_ms'])
            self.services.log.add(
                'benchmark', algorithm, file_bytes,
                {'cipher_ms': result['encrypt_median_ms'], 'auth_ms': result['authentication_median_ms'],
                 'total_ms': total_ms},
                details=f'medians of {repeat} runs; decrypt {result["decrypt_median_ms"]:.4f} ms; '
                        f'package {int(result["package_bytes"])} bytes')
            engine = {'algorithm': algorithm, 'label': result['label'],
                      'secure': algorithm not in Algorithm.CLASSICAL}
            for name in self.BENCHMARK_FIGURES:
                engine[name] = result[name]
            engine['stages'] = result['individual']
            engine['frequencies'] = self._rounded(result['freq']) if result['freq'] else None
            engines.append(engine)
        first = next(iter(results.values()))        # the input is the same for every engine
        return {'repeat': repeat, 'file_bytes': file_bytes, 'source_entropy': first['source_entropy'],
                'input_frequencies': self._rounded(first['input_freq']),
                'engines': engines}

    def job_status(self, inputs):
        return self.services.jobs.get(inputs.text('job', limit=64)).snapshot()

    def cancel_job(self, inputs):
        return self.services.jobs.cancel(inputs.text('job', limit=64)).snapshot()

    # ------------------------------------------------------------ integrity laboratory
    def integrity(self, inputs):
        """Check the genuine package, then a copy with one part changed."""
        package = Package.parse(inputs.package_text())
        field = inputs.choice('field', TamperTest.FIELDS)
        if field == 'signature':
            # A changed signature is only noticed by a receiver who can check it.
            signature = self.describe_signature(package)
            if signature is None:
                raise CipherShareError('This package is not signed, so it has no signature to change.')
            if signature['state'] == 'unknown':
                raise CipherShareError('The signer\'s public key is not on this computer, so the signature '
                                       'cannot be checked here. Add it on the Keys page first.')
        credentials = self.opening_credentials(inputs, package)
        result = TamperTest(self.services.registry).run(package, field, credentials)
        self.services.log.add('integrity test', package.algorithm, package.original_bytes,
                              {'auth_ms': result['authentic_ms'], 'total_ms': result['authentic_ms']},
                              outcome='tampering detected' if result['rejected'] else 'TAMPERING NOT DETECTED',
                              details=f'changed: {field}')
        return {'algorithm': package.algorithm, 'label': self.services.registry.for_package(package).label,
                'field': field, 'authentic_ms': result['authentic_ms'], 'rejected': result['rejected'],
                'tampered': result['tampered'].to_bytes().decode('utf-8'),
                'tampered_name': 'tampered_' + FileName.safe(package.original_name)[:80]
                                 + Package.EXTENSION + '.txt'}
