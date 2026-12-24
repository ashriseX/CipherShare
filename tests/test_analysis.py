"""Attack laboratory, benchmark, tamper test, activity log."""
import threading
import unittest

from ciphershare import Algorithm, CipherShareError
from ciphershare.analysis import (Benchmark, CaesarAttack, Cryptanalyst, HybridAttack, TamperTest,
                                  TextStatistics, VigenereAttack)
from ciphershare.ciphers import CaesarCipher, ClassicalSettings, VigenereCipher
from ciphershare.engines import Credentials, EngineRegistry
from ciphershare.keys import AesKey, HmacKey, PostQuantumSupport
from ciphershare.reporting import ActivityLog

from .support import ENGLISH


class TextStatisticsTests(unittest.TestCase):
    def test_letters_and_distribution(self):
        self.assertEqual(TextStatistics.ascii_letters('Héllo, Wörld 42!'), 'HLLOWRLD')
        distribution = TextStatistics.letter_distribution('aab')
        self.assertEqual(distribution['A']['count'], 2)
        self.assertAlmostEqual(distribution['A']['percent'], 200 / 3)
        self.assertEqual(distribution['Z'], {'count': 0, 'percent': 0})
        self.assertEqual(len(distribution), 26)
        self.assertEqual(TextStatistics.letter_distribution('123')['A']['percent'], 0)

    def test_entropy(self):
        self.assertEqual(TextStatistics.shannon_entropy_bytes(b''), 0.0)
        self.assertEqual(TextStatistics.shannon_entropy_bytes(b'aaaa'), 0.0)
        self.assertAlmostEqual(TextStatistics.shannon_entropy_bytes(bytes(range(256))), 8.0)
        self.assertAlmostEqual(TextStatistics.shannon_entropy_bytes(b'abab'), 1.0)

    def test_english_scores_better_than_scrambled_text(self):
        scrambled = VigenereCipher('QXZJKV').encrypt(ENGLISH)
        self.assertLess(TextStatistics.quality_score(ENGLISH), TextStatistics.quality_score(scrambled))
        self.assertGreater(TextStatistics.index_of_coincidence(ENGLISH), .06)
        self.assertLess(TextStatistics.index_of_coincidence(scrambled), .05)
        self.assertEqual(TextStatistics.quality_score('12345'), float('inf'))
        self.assertEqual(TextStatistics.chi_squared(''), float('inf'))
        self.assertAlmostEqual(sum(TextStatistics.ENGLISH), 1.0, places=2)


class AttackTests(unittest.TestCase):
    def setUp(self):
        self.analyst = Cryptanalyst()

    def test_caesar_is_broken(self):
        for shift in (1, 7, 13, 25):
            cipher = CaesarCipher(shift).encrypt(ENGLISH)
            report = self.analyst.attack(cipher, Algorithm.CAESAR, baseline=ENGLISH)
            self.assertEqual(report['status'], 'exact plaintext recovered')
            self.assertEqual(report['candidates'][0]['key'], str(shift))
            self.assertEqual(report['attempts'], 26)
        self.assertEqual(len(CaesarAttack().candidates('abc')), 26)

    def test_vigenere_is_broken(self):
        for keyword in ('LEMON', 'SECURE', 'KEY'):
            cipher = VigenereCipher(keyword).encrypt(ENGLISH)
            report = self.analyst.attack(cipher, Algorithm.VIGENERE, baseline=ENGLISH, budget_seconds=20)
            self.assertEqual(report['status'], 'exact plaintext recovered', keyword)
            self.assertTrue(report['exact_plaintext'])
            self.assertEqual(report['candidates'][0]['key'], keyword)
            self.assertTrue(report['key_lengths'])

    def test_hybrid_is_broken_with_the_right_transposition_guess(self):
        settings = ClassicalSettings(5, 'LEMON', 'CIPHER')
        cipher = settings.chain_for(Algorithm.HYBRID).encrypt(ENGLISH)[0]
        report = self.analyst.attack(cipher, Algorithm.HYBRID, baseline=ENGLISH,
                                     transposition_guesses=['WRONG', 'cipher', 'bad guess!', 'CIPHER'],
                                     budget_seconds=30)
        self.assertEqual(report['status'], 'exact plaintext recovered')
        self.assertIn('Transposition=CIPHER', report['candidates'][0]['key'])
        # Caesar 5 then Vigenère LEMON is one effective Vigenère key: each letter moved on by 5.
        self.assertIn('effective Vigenère=QJRTS', report['candidates'][0]['key'])

    def test_hybrid_is_not_broken_without_the_transposition_keyword(self):
        settings = ClassicalSettings(5, 'LEMON', 'CIPHER')
        cipher = settings.chain_for(Algorithm.HYBRID).encrypt(ENGLISH)[0]
        report = self.analyst.attack(cipher, Algorithm.HYBRID, baseline=ENGLISH,
                                     transposition_guesses=['WRONG', 'GUESSES'], budget_seconds=10)
        self.assertEqual(report['status'], 'not recovered within budget')
        self.assertFalse(report['exact_plaintext'])

    def test_a_candidate_without_the_original_is_never_called_recovered(self):
        report = self.analyst.attack(CaesarCipher(3).encrypt(ENGLISH), Algorithm.CAESAR)
        self.assertEqual(report['status'], 'unverified candidate')
        self.assertNotIn('exact_plaintext', report)

    def test_input_rules(self):
        with self.assertRaisesRegex(CipherShareError, 'at least one candidate'):
            self.analyst.attack('abc' * 20, Algorithm.HYBRID, transposition_guesses=['', '123'])
        with self.assertRaisesRegex(CipherShareError, '15 English letters'):
            self.analyst.attack('short', Algorithm.VIGENERE)
        with self.assertRaisesRegex(CipherShareError, 'Only Caesar'):
            self.analyst.attack('abc', Algorithm.AES)
        with self.assertRaisesRegex(CipherShareError, 'Only Caesar'):
            self.analyst.attack('abc', Algorithm.PQ_MLKEM)
        with self.assertRaises(CipherShareError):
            self.analyst.attack(b'bytes', Algorithm.CAESAR)

    def test_budget_is_clamped_and_cancel_is_honoured(self):
        self.assertEqual(self.analyst.attack('abc', Algorithm.CAESAR, budget_seconds=9999)['budget_seconds'], 45)
        self.assertEqual(self.analyst.attack('abc', Algorithm.CAESAR, budget_seconds=-3)['budget_seconds'], 1)
        stop = threading.Event()
        stop.set()
        report = self.analyst.attack(VigenereCipher('LEMON').encrypt(ENGLISH), Algorithm.VIGENERE,
                                     stop_event=stop)
        self.assertTrue(report['cancelled'])
        self.assertEqual(report['candidates'], [])
        self.assertEqual(report['status'], 'cancelled/timeout/no candidates')

    def test_attack_classes_directly(self):
        cipher = VigenereCipher('ORANGE').encrypt(ENGLISH)
        candidates, attempts, lengths = VigenereAttack(max_key_length=8).candidates(cipher)
        self.assertEqual(candidates[0]['key'], 'ORANGE')
        self.assertGreater(attempts, 0)
        self.assertLessEqual(max(length for length, _ in lengths), 8)
        self.assertEqual(HybridAttack(['secret', 'SECRET', 'x1']).keywords, ['SECRET'])


class BenchmarkTests(unittest.TestCase):
    def test_runs_every_available_engine(self):
        seen = []
        results = Benchmark().run(ENGLISH.encode(), repeat=2, progress=lambda done, total: seen.append((done, total)))
        expected = {Algorithm.HYBRID, Algorithm.AES}
        if PostQuantumSupport.available:
            expected |= set(Algorithm.POST_QUANTUM)
        self.assertEqual(set(results), expected)
        self.assertEqual(seen[-1], (2 * len(expected), 2 * len(expected)))
        for algorithm, result in results.items():
            self.assertEqual(len(result['observations']), 2)
            self.assertGreater(result['package_bytes'], len(ENGLISH))
            self.assertGreaterEqual(result['encrypt_max_ms'], result['encrypt_min_ms'])
            self.assertTrue(result['label'])
            self.assertEqual(result['freq'] is not None, algorithm == Algorithm.HYBRID)
        self.assertGreater(results[Algorithm.AES]['ciphertext_entropy'], results[Algorithm.AES]['source_entropy'])
        if PostQuantumSupport.available:
            self.assertGreater(results[Algorithm.PQ_MLKEM]['key_wrap_median_ms'], 0)

    def test_input_rules(self):
        for bad in (0, 51, 2.0, '3', True):
            with self.assertRaisesRegex(CipherShareError, '1–50'):
                Benchmark().run(b'text', repeat=bad)
        with self.assertRaisesRegex(CipherShareError, 'UTF-8'):
            Benchmark().run(b'\xff\xfe', repeat=1)

    def test_cancel(self):
        stop = threading.Event()
        stop.set()
        with self.assertRaisesRegex(CipherShareError, 'cancelled'):
            Benchmark().run(b'text', repeat=3, cancel_event=stop)


class TamperTestTests(unittest.TestCase):
    def test_shared_key_engines(self):
        registry = EngineRegistry()
        credentials = Credentials(hmac_key=HmacKey.generate(), aes_key=AesKey.generate())
        tamper = TamperTest(registry)
        for algorithm in (Algorithm.HYBRID, Algorithm.VIGENERE, Algorithm.AES):
            package, _ = registry.get(algorithm).encrypt(b'hello there', 'a.txt', credentials)
            before = package.to_bytes()
            for field in ('ciphertext', 'tag', 'header'):
                result = tamper.run(package, field, credentials)
                self.assertTrue(result['rejected'], (algorithm, field))
                self.assertGreaterEqual(result['authentic_ms'], 0)
            self.assertEqual(package.to_bytes(), before)          # only the copy was changed
            with self.assertRaisesRegex(CipherShareError, 'Only post-quantum'):
                tamper.tampered_copy(package, 'kem')
            with self.assertRaisesRegex(CipherShareError, 'Unknown tampering'):
                tamper.tampered_copy(package, 'nonce')

    def test_a_wrong_key_fails_before_any_tampering(self):
        registry = EngineRegistry()
        package, _ = registry.get(Algorithm.AES).encrypt(b'hi', 'a.txt', Credentials(aes_key=AesKey.generate()))
        with self.assertRaises(CipherShareError):
            TamperTest(registry).run(package, 'tag', Credentials(aes_key=AesKey.generate()))


class ActivityLogTests(unittest.TestCase):
    def test_records_and_csv(self):
        log = ActivityLog()
        log.add('encrypt', Algorithm.AES, 12, {'cipher_ms': 1.234567, 'total_ms': 2}, details='=cmd|calc')
        log.add('attack', Algorithm.CAESAR, 5, outcome='unverified candidate', attempts=26, budget_seconds=6)
        records = log.records()
        self.assertEqual(len(records), 2)
        self.assertEqual(records[0]['cipher_ms'], 1.23457)
        self.assertEqual(list(records[0]), ActivityLog.FIELDS)
        csv_text = log.to_csv()
        self.assertTrue(csv_text.startswith('\ufefftimestamp_utc,action,algorithm'))
        self.assertIn("'=cmd|calc", csv_text)                     # not runnable as a formula
        self.assertEqual(len(csv_text.strip().splitlines()), 3)
        records.clear()
        self.assertEqual(len(log.records()), 2)                   # callers get a copy

    def test_formula_guard(self):
        for risky in ('=1+1', '+1', '-1', '@x', '\tx'):
            self.assertTrue(ActivityLog.protect_cell(risky).startswith("'"))
        self.assertEqual(ActivityLog.protect_cell('plain 1.5'), 'plain 1.5')
        self.assertEqual(ActivityLog.protect_cell(12), '12')

    def test_log_is_bounded(self):
        log = ActivityLog()
        for i in range(ActivityLog.MAX_RECORDS + 25):
            log.add('x', 'y', i)
        self.assertEqual(len(log.records()), ActivityLog.MAX_RECORDS)
        self.assertEqual(log.records()[-1]['file_bytes'], ActivityLog.MAX_RECORDS + 24)


if __name__ == '__main__':
    unittest.main()
