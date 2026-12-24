"""Classical and AES engines, the registry and the package validator."""
import copy
import json
import unittest

from ciphershare import Algorithm, CipherShareError, Limits
from ciphershare.ciphers import ClassicalSettings
from ciphershare.engines import AesGcmEngine, ClassicalEngine, Credentials, EngineRegistry
from ciphershare.keys import AesKey, HmacKey
from ciphershare.packages import Package

from .support import as_file, flip


class SharedKeyEngineTests(unittest.TestCase):
    def setUp(self):
        self.registry = EngineRegistry()
        self.settings = ClassicalSettings.random()
        self.credentials = Credentials(hmac_key=HmacKey.generate(), aes_key=AesKey.generate(),
                                       settings=self.settings)
        self.text = 'Hello, wörld! The quick brown fox.\r\nSecond line.\n'.encode('utf-8')

    def test_round_trips_and_versions(self):
        for algorithm, version in ((Algorithm.HYBRID, 2), (Algorithm.CAESAR, 2),
                                   (Algorithm.VIGENERE, 2), (Algorithm.AES, 1)):
            with self.subTest(algorithm=algorithm):
                engine = self.registry.get(algorithm)
                package, metrics = engine.encrypt(self.text, 'note.txt', self.credentials)
                self.assertEqual(package.version, version)
                self.assertEqual(package.header['encoding'], 'utf-8')
                self.assertNotIn('kem', package.header)
                self.assertEqual(package.original_name, 'note.txt')
                self.assertGreaterEqual(metrics['total_ms'], metrics['cipher_ms'])
                recovered, _ = engine.decrypt(package.to_bytes(), self.credentials)
                self.assertEqual(recovered, self.text)

    def test_receiver_of_a_classical_package_needs_only_the_hmac_key(self):
        for algorithm in Algorithm.CLASSICAL:
            engine = self.registry.get(algorithm)
            package, _ = engine.encrypt(self.text, 'note.txt', self.credentials)
            receiver = Credentials(hmac_key=self.credentials.hmac_key)   # no cipher settings
            self.assertEqual(engine.decrypt(package.to_bytes(), receiver)[0], self.text)

    def test_cipher_settings_are_not_readable_in_the_package(self):
        settings = ClassicalSettings(11, 'ORANGEJUICE', 'PINEAPPLES')
        credentials = Credentials(hmac_key=self.credentials.hmac_key, settings=settings)
        package, _ = self.registry.get(Algorithm.HYBRID).encrypt(self.text, 'n.txt', credentials)
        saved = package.to_bytes().decode('utf-8')
        self.assertNotIn('ORANGEJUICE', saved)
        self.assertNotIn('PINEAPPLES', saved)
        self.assertNotIn(self.credentials.hmac_key, saved)

    def test_text_only_engines_refuse_binary(self):
        for algorithm in Algorithm.CLASSICAL + (Algorithm.AES,):
            with self.assertRaisesRegex(CipherShareError, 'UTF-8'):
                self.registry.get(algorithm).encrypt(b'\xff\xfe\x00binary', 'a.bin', self.credentials)

    def test_size_limit(self):
        with self.assertRaisesRegex(CipherShareError, '8 MiB'):
            AesGcmEngine().encrypt(b'a' * (Limits.MAX_FILE_BYTES + 1), 'big.txt', self.credentials)
        with self.assertRaises(CipherShareError):
            AesGcmEngine().encrypt('not bytes', 'a.txt', self.credentials)

    def test_wrong_keys(self):
        aes = self.registry.get(Algorithm.AES)
        package, _ = aes.encrypt(self.text, 'n.txt', self.credentials)
        with self.assertRaisesRegex(CipherShareError, 'authentication failed'):
            aes.decrypt(package, Credentials(aes_key=AesKey.generate()))
        hybrid = self.registry.get(Algorithm.HYBRID)
        package, _ = hybrid.encrypt(self.text, 'n.txt', self.credentials)
        with self.assertRaisesRegex(CipherShareError, 'HMAC verification failed'):
            hybrid.decrypt(package, Credentials(hmac_key=HmacKey.generate()))

    def test_malformed_keys(self):
        for bad in ('', 'zz', 'ab' * 31, 'ab' * 33, None):
            with self.assertRaisesRegex(CipherShareError, '64 hexadecimal'):
                HmacKey.parse(bad)
        for bad in ('', 'not base64!', AesKey.generate()[:-4], None):
            with self.assertRaises(CipherShareError):
                AesKey.parse(bad)
        self.assertEqual(len(HmacKey.parse(HmacKey.generate())), 32)
        self.assertEqual(len(AesKey.parse(' ' + AesKey.generate() + '\n')), 32)

    def test_any_change_is_rejected(self):
        for algorithm in (Algorithm.HYBRID, Algorithm.CAESAR, Algorithm.AES):
            engine = self.registry.get(algorithm)
            original, _ = engine.encrypt(self.text, 'note.txt', self.credentials)
            changes = {
                'ciphertext': lambda d: d.__setitem__('ciphertext', flip(d['ciphertext'], 3)),
                'tag': lambda d: d.__setitem__('tag', flip(d['tag'])),
                'name': lambda d: d['header'].__setitem__('original_name', 'other.txt'),
                'created': lambda d: d['header'].__setitem__('created_utc', '2001-01-01T00:00:00+00:00'),
                'size': lambda d: d['header'].__setitem__('original_bytes', len(self.text) + 1),
            }
            if algorithm == Algorithm.AES:
                changes['nonce'] = lambda d: d.__setitem__('nonce', flip(d['nonce']))
            else:
                changes['plaintext check'] = lambda d: d.__setitem__(
                    'plaintext_check', flip(d['plaintext_check']))
                changes['sealed settings'] = lambda d: d['header']['wrapped_keys'].__setitem__(
                    'data', flip(d['header']['wrapped_keys']['data'], 5))
            for label, change in changes.items():
                with self.subTest(algorithm=algorithm, changed=label):
                    document = copy.deepcopy(original.document)
                    change(document)
                    with self.assertRaises(CipherShareError):
                        engine.decrypt(as_file(document), self.credentials)
                    with self.assertRaises(CipherShareError):
                        engine.verify(as_file(document), self.credentials)
            self.assertEqual(engine.decrypt(original, self.credentials)[0], self.text)

    def test_registry(self):
        self.assertEqual({engine.algorithm for engine in self.registry.all()}, set(Algorithm.ALL))
        for bad in ('ROT13', '', None, 5, ['x']):
            with self.assertRaisesRegex(CipherShareError, 'Unsupported'):
                self.registry.get(bad)
        with self.assertRaises(CipherShareError):
            ClassicalEngine(Algorithm.AES)
        package, _ = self.registry.get(Algorithm.AES).encrypt(self.text, 'n.txt', self.credentials)
        self.assertIs(self.registry.for_package(package), self.registry.get(Algorithm.AES))
        with self.assertRaisesRegex(CipherShareError, 'not HYBRID_V1'):
            self.registry.get(Algorithm.HYBRID).decrypt(package, self.credentials)

    def test_engine_descriptions(self):
        for engine in self.registry.all():
            self.assertTrue(engine.label and engine.summary and engine.key_kind)
            self.assertEqual(engine.secure, engine.algorithm not in Algorithm.CLASSICAL)
            self.assertEqual(engine.any_file_type, engine.algorithm in Algorithm.POST_QUANTUM)


class PackageValidatorTests(unittest.TestCase):
    def setUp(self):
        self.credentials = Credentials(hmac_key=HmacKey.generate(), aes_key=AesKey.generate())
        self.aes, _ = AesGcmEngine().encrypt(b'hello', 'a.txt', self.credentials)
        self.hybrid, _ = ClassicalEngine().encrypt(b'hello', 'a.txt', self.credentials)

    def broken(self, package, change):
        document = copy.deepcopy(package.document)
        change(document)
        with self.assertRaises(CipherShareError):
            Package.parse(as_file(document))

    def test_rubbish(self):
        for bad in (b'', b'not json', b'[]', b'{}', b'null', b'\xff\xfe', '{"magic": "CIPHERSHARE"}',
                    b'{"magic":"CIPHERSHARE","header":5}', b'[' * 100000):
            with self.assertRaises(CipherShareError):
                Package.parse(bad)
        with self.assertRaisesRegex(CipherShareError, 'size limit'):
            Package.parse(b' ' * (Limits.MAX_PACKAGE_BYTES + 1))

    def test_header_rules(self):
        for package in (self.aes, self.hybrid):
            Package.parse(package.to_bytes())
            self.broken(package, lambda d: d.__setitem__('magic', 'OTHER'))
            self.broken(package, lambda d: d['header'].__setitem__('version', 9))
            self.broken(package, lambda d: d['header'].__setitem__('version', 1.0))
            self.broken(package, lambda d: d['header'].__setitem__('version', True))
            self.broken(package, lambda d: d['header'].__setitem__('algorithm', 'ROT13'))
            self.broken(package, lambda d: d['header'].__setitem__('encoding', 'binary'))
            self.broken(package, lambda d: d['header'].__setitem__('original_bytes', -1))
            self.broken(package, lambda d: d['header'].__setitem__('original_bytes', 1.5))
            self.broken(package, lambda d: d['header'].__setitem__('original_bytes', Limits.MAX_FILE_BYTES + 1))
            self.broken(package, lambda d: d['header'].__setitem__('original_name', 'x' * 121))
            self.broken(package, lambda d: d['header'].__setitem__('original_name', 5))
            self.broken(package, lambda d: d['header'].__setitem__('notes', 'n' * 5000))
            self.broken(package, lambda d: d['header'].__setitem__('extra', float('nan')))
            self.broken(package, lambda d: d.pop('ciphertext'))
            self.broken(package, lambda d: d.pop('tag'))
            self.broken(package, lambda d: d.__setitem__('ciphertext', 'not base64!'))
            self.broken(package, lambda d: d['header'].__setitem__('recipient_key', 'ab' * 32))

    def test_engine_specific_rules(self):
        self.broken(self.aes, lambda d: d['header'].__setitem__('version', 2))
        self.broken(self.aes, lambda d: d.pop('nonce'))
        self.broken(self.aes, lambda d: d.__setitem__('tag', d['tag'][:-4]))
        self.broken(self.hybrid, lambda d: d.pop('plaintext_check'))
        self.broken(self.hybrid, lambda d: d['header'].pop('wrapped_keys'))
        self.broken(self.hybrid, lambda d: d['header']['wrapped_keys'].__setitem__('extra', 'AAAA'))
        self.broken(self.hybrid, lambda d: d['header']['wrapped_keys'].__setitem__('salt', 'AAAA'))
        self.broken(self.hybrid, lambda d: d['header'].__setitem__('version', 1))   # v1 has no bundle

    def test_package_accessors(self):
        again = Package.parse(self.hybrid.to_bytes().decode('utf-8'))
        self.assertEqual(again.document, json.loads(self.hybrid.to_bytes()))
        self.assertEqual(again.algorithm, Algorithm.HYBRID)
        self.assertFalse(again.is_post_quantum)
        self.assertIsNone(again.recipient_fingerprint)
        self.assertRegex(again.ciphertext_sha256(), r'^[0-9a-f]{64}$')
        self.assertEqual(len(again.ciphertext_text()), 5)
        with self.assertRaisesRegex(CipherShareError, 'not applicable'):
            self.aes.ciphertext_text()


if __name__ == '__main__':
    unittest.main()
