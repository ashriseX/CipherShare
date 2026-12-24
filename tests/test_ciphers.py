import random
import string
import unittest

from ciphershare import Algorithm, CipherShareError
from ciphershare.ciphers import (CaesarCipher, CipherChain, ClassicalCipher, ClassicalSettings,
                                 ColumnarTranspositionCipher, VigenereCipher)


class CaesarCipherTests(unittest.TestCase):
    def test_known_answer(self):
        self.assertEqual(CaesarCipher(3).encrypt('Hello, World! xyz'), 'Khoor, Zruog! abc')
        self.assertEqual(CaesarCipher(3).decrypt('Khoor, Zruog! abc'), 'Hello, World! xyz')

    def test_only_english_letters_change(self):
        text = 'Çağrı 123 — naïve\r\n\t'
        self.assertEqual(CaesarCipher(5).decrypt(CaesarCipher(5).encrypt(text)), text)
        self.assertEqual(CaesarCipher(0).encrypt(text), text)

    def test_shift_validation(self):
        for good in (0, 25, '7', ' 12 '):
            CaesarCipher(good)
        for bad in (-1, 26, 100, '', 'x', None, True, 2.5, '1e1'):
            with self.assertRaises(CipherShareError):
                CaesarCipher(bad)


class VigenereCipherTests(unittest.TestCase):
    def test_known_answer(self):
        self.assertEqual(VigenereCipher('LEMON').encrypt('ATTACKATDAWN'), 'LXFOPVEFRNHR')
        self.assertEqual(VigenereCipher('lemon').decrypt('LXFOPVEFRNHR'), 'ATTACKATDAWN')

    def test_non_letters_do_not_use_up_the_keyword(self):
        self.assertEqual(VigenereCipher('LEMON').encrypt('ATT ACK, AT DAWN'), 'LXF OPV, EF RNHR')

    def test_keyword_validation(self):
        for bad in ('', '  ', 'KEY1', 'two words', 'É', 'A' * 65, None, 5):
            with self.assertRaises(CipherShareError):
                VigenereCipher(bad)


class ColumnarTranspositionCipherTests(unittest.TestCase):
    def test_known_answer(self):
        cipher = ColumnarTranspositionCipher('ZEBRAS')
        self.assertEqual(cipher.encrypt('WEAREDISCOVEREDFLEEATONCE'), 'EVLNACDTESEAROFODEECWIREE')
        self.assertEqual(cipher.decrypt('EVLNACDTESEAROFODEECWIREE'), 'WEAREDISCOVEREDFLEEATONCE')

    def test_every_length_round_trips(self):
        rng = random.Random(7)
        for keyword in ('A', 'AB', 'ZEBRAS', 'BANANA', 'QWERTYUIOP'):
            cipher = ColumnarTranspositionCipher(keyword)
            for length in range(0, 60):
                text = ''.join(rng.choice(string.printable) for _ in range(length))
                self.assertEqual(cipher.decrypt(cipher.encrypt(text)), text, (keyword, length))

    def test_letters_are_moved_not_changed(self):
        text = 'the quick brown fox jumps over the lazy dog'
        self.assertEqual(sorted(ColumnarTranspositionCipher('SECRET').encrypt(text)), sorted(text))

    def test_repeated_letters_keep_left_to_right_order(self):
        self.assertEqual(ColumnarTranspositionCipher('BAB').column_order(), [1, 0, 2])


class CipherChainTests(unittest.TestCase):
    def test_hybrid_is_caesar_then_vigenere_then_transposition(self):
        settings = ClassicalSettings(3, 'LEMON', 'ZEBRAS')
        chain = settings.chain_for(Algorithm.HYBRID)
        self.assertEqual([type(stage) for stage in chain.stages],
                         [CaesarCipher, VigenereCipher, ColumnarTranspositionCipher])
        text = 'Attack at dawn, 5 o\'clock sharp.'
        by_hand = ColumnarTranspositionCipher('ZEBRAS').encrypt(
            VigenereCipher('LEMON').encrypt(CaesarCipher(3).encrypt(text)))
        cipher, timings = chain.encrypt(text)
        self.assertEqual(cipher, by_hand)
        self.assertEqual(set(timings), set(CipherChain.STAGE_TIMINGS))
        self.assertEqual(chain.decrypt(cipher)[0], text)

    def test_single_stage_chains(self):
        settings = ClassicalSettings(4, 'KEY', 'UNUSED')
        self.assertEqual(settings.chain_for(Algorithm.CAESAR).encrypt('abc')[0], 'efg')
        self.assertEqual(settings.chain_for(Algorithm.VIGENERE).encrypt('abc')[0],
                         VigenereCipher('KEY').encrypt('abc'))
        unused = settings.chain_for(Algorithm.CAESAR).encrypt('abc')[1]
        self.assertEqual(unused['vigenere_ms'], 0.0)
        self.assertEqual(unused['transposition_ms'], 0.0)


class ClassicalSettingsTests(unittest.TestCase):
    def test_random_settings_are_valid(self):
        for _ in range(20):
            settings = ClassicalSettings.random().validated_for(Algorithm.HYBRID)
            self.assertIn(settings.shift, range(1, 26))
            self.assertRegex(settings.vigenere, r'^[A-Z]{6}$')
            self.assertRegex(settings.transposition, r'^[A-Z]{6}$')

    def test_only_the_values_in_use_are_checked(self):
        ClassicalSettings(3, '', '').validated_for(Algorithm.CAESAR)
        ClassicalSettings('x', 'KEY', '').validated_for(Algorithm.VIGENERE)
        for algorithm, settings in ((Algorithm.CAESAR, ClassicalSettings(99, 'KEY', 'KEY')),
                                    (Algorithm.VIGENERE, ClassicalSettings(3, '1', 'KEY')),
                                    (Algorithm.HYBRID, ClassicalSettings(3, 'KEY', ''))):
            with self.assertRaises(CipherShareError):
                settings.validated_for(algorithm)

    def test_sealed_form_holds_only_what_the_algorithm_uses(self):
        settings = ClassicalSettings(9, 'LEMON', 'ZEBRAS')
        self.assertEqual(settings.sealed_form(Algorithm.HYBRID),
                         {'shift': 9, 'vigenere': 'LEMON', 'transposition': 'ZEBRAS'})
        self.assertEqual(settings.sealed_form(Algorithm.CAESAR),
                         {'shift': 9, 'vigenere': '', 'transposition': ''})
        self.assertEqual(settings.sealed_form(Algorithm.VIGENERE),
                         {'shift': 0, 'vigenere': 'LEMON', 'transposition': ''})
        back = ClassicalSettings.from_sealed_form(Algorithm.CAESAR, settings.sealed_form(Algorithm.CAESAR))
        self.assertEqual(back.shift, 9)

    def test_keyword_helper(self):
        self.assertEqual(ClassicalCipher.validate_keyword(' secret '), 'SECRET')


if __name__ == '__main__':
    unittest.main()
