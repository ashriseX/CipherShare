"""The post-quantum engines."""
import copy
import os
import unittest

from ciphershare import Algorithm, CipherShareError
from ciphershare.analysis import TamperTest
from ciphershare.engines import Credentials, EngineRegistry, FileKeyEnvelope, PostQuantumEngine
from ciphershare.keys import AesKey, KeyPair, PostQuantumSupport, PublicKey, PublicKeyFile
from ciphershare.packages import Package

from .support import as_file, flip


@unittest.skipUnless(PostQuantumSupport.available, 'the installed cryptography package has no ML-KEM')
class PostQuantumEngineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.registry = EngineRegistry()
        cls.alice = KeyPair.generate('Alice')
        cls.bob = KeyPair.generate('Bob')
        cls.to_alice = Credentials(recipient=cls.alice.public)
        cls.as_alice = Credentials(private_key=cls.alice)
        cls.as_bob = Credentials(private_key=cls.bob)
        cls.payload = bytes(range(256)) * 8 + os.urandom(321)

    def make(self, algorithm, data=None, name='photo.png') -> Package:
        return self.registry.get(algorithm).encrypt(
            self.payload if data is None else data, name, self.to_alice)[0]

    def open(self, package, credentials=None):
        package = Package.parse(package)
        return self.registry.for_package(package).decrypt(package, credentials or self.as_alice)

    def assert_rejected(self, package, credentials=None):
        with self.assertRaises(CipherShareError):
            self.open(package, credentials)

    def test_round_trip_any_bytes(self):
        for algorithm in Algorithm.POST_QUANTUM:
            for data in (b'', b'\x00', self.payload, os.urandom(1024 * 1024)):
                with self.subTest(algorithm=algorithm, size=len(data)):
                    package = self.make(algorithm, data)
                    self.assertEqual(package.version, 3)
                    self.assertEqual(package.header['encoding'], 'binary')
                    self.assertEqual(package.recipient_fingerprint, self.alice.fingerprint)
                    recovered, timings = self.open(package.to_bytes())
                    self.assertEqual(recovered, data)
                    self.assertIn('key_unlock_ms', timings)

    def test_every_package_is_different(self):
        for algorithm in Algorithm.POST_QUANTUM:
            first, second = self.make(algorithm).document, self.make(algorithm).document
            self.assertNotEqual(first['header']['kem']['mlkem_ct'], second['header']['kem']['mlkem_ct'])
            self.assertNotEqual(first['header']['kem']['wrapped_key'], second['header']['kem']['wrapped_key'])
            self.assertNotEqual(first['ciphertext'], second['ciphertext'])
            self.assertNotEqual(first['nonce'], second['nonce'])

    def test_combined_mode_carries_a_one_time_x25519_key(self):
        self.assertNotIn('x25519_eph', self.make(Algorithm.PQ_MLKEM).header['kem'])
        first = self.make(Algorithm.PQ_X25519_MLKEM).header['kem']['x25519_eph']
        second = self.make(Algorithm.PQ_X25519_MLKEM).header['kem']['x25519_eph']
        self.assertEqual(len(flip(first)), len(first))
        self.assertNotEqual(first, second)

    def test_wrong_private_key(self):
        for algorithm in Algorithm.POST_QUANTUM:
            with self.assertRaisesRegex(CipherShareError, 'different key pair'):
                self.open(self.make(algorithm), self.as_bob)

    def test_wrong_key_with_rewritten_recipient(self):
        """Relabelling a package for Bob does not let Bob open it."""
        for algorithm in Algorithm.POST_QUANTUM:
            document = copy.deepcopy(self.make(algorithm).document)
            document['header']['recipient_key'] = self.bob.fingerprint
            self.assert_rejected(document, self.as_bob)
            self.assert_rejected(document, self.as_alice)

    def test_missing_private_key(self):
        for credentials in (Credentials(), Credentials(private_key=self.alice.public),
                            Credentials(aes_key=AesKey.generate())):
            with self.assertRaisesRegex(CipherShareError, 'private key'):
                self.open(self.make(Algorithm.PQ_MLKEM), credentials)

    def test_any_changed_field_is_rejected(self):
        for algorithm in Algorithm.POST_QUANTUM:
            original = self.make(algorithm)
            self.assertEqual(self.open(original)[0], self.payload)
            kem = lambda d: d['header']['kem']   # noqa: E731
            changes = {
                'ciphertext': lambda d: d.__setitem__('ciphertext', flip(d['ciphertext'], 7)),
                'tag': lambda d: d.__setitem__('tag', flip(d['tag'])),
                'nonce': lambda d: d.__setitem__('nonce', flip(d['nonce'])),
                'name': lambda d: d['header'].__setitem__('original_name', 'other.png'),
                'created': lambda d: d['header'].__setitem__('created_utc', '2001-01-01T00:00:00+00:00'),
                'notes': lambda d: d['header'].__setitem__('notes', 'changed'),
                'size': lambda d: d['header'].__setitem__('original_bytes', len(self.payload) + 1),
                'recipient': lambda d: d['header'].__setitem__('recipient_key', 'ab' * 32),
                'kem first byte': lambda d: kem(d).__setitem__('mlkem_ct', flip(kem(d)['mlkem_ct'], 0)),
                'kem middle byte': lambda d: kem(d).__setitem__('mlkem_ct', flip(kem(d)['mlkem_ct'], 500)),
                'kem last byte': lambda d: kem(d).__setitem__('mlkem_ct', flip(kem(d)['mlkem_ct'], -1)),
                'wrap nonce': lambda d: kem(d).__setitem__('nonce', flip(kem(d)['nonce'])),
                'wrapped key': lambda d: kem(d).__setitem__('wrapped_key', flip(kem(d)['wrapped_key'], 20)),
            }
            if algorithm == Algorithm.PQ_X25519_MLKEM:
                changes['x25519 one-time key'] = lambda d: kem(d).__setitem__(
                    'x25519_eph', flip(kem(d)['x25519_eph'], 5))
            for label, change in changes.items():
                with self.subTest(algorithm=algorithm, changed=label):
                    document = copy.deepcopy(original.document)
                    change(document)
                    self.assert_rejected(document)
                    self.assert_rejected(as_file(document))

    def test_modes_cannot_be_swapped(self):
        """A combined package must not open as an ML-KEM-only one, or the reverse."""
        combined = self.make(Algorithm.PQ_X25519_MLKEM).document
        downgraded = copy.deepcopy(combined)
        downgraded['header']['algorithm'] = Algorithm.PQ_MLKEM
        self.assert_rejected(downgraded)                      # leftover X25519 field
        del downgraded['header']['kem']['x25519_eph']
        self.assert_rejected(downgraded)                      # well formed, wrong keys
        upgraded = copy.deepcopy(self.make(Algorithm.PQ_MLKEM).document)
        upgraded['header']['algorithm'] = Algorithm.PQ_X25519_MLKEM
        self.assert_rejected(upgraded)                        # missing X25519 field
        upgraded['header']['kem']['x25519_eph'] = combined['header']['kem']['x25519_eph']
        self.assert_rejected(upgraded)

    def test_key_blocks_cannot_be_transplanted(self):
        first = copy.deepcopy(self.make(Algorithm.PQ_X25519_MLKEM).document)
        first['header']['kem'] = self.make(Algorithm.PQ_X25519_MLKEM).document['header']['kem']
        self.assert_rejected(first)

    def test_malformed_packages(self):
        good = self.make(Algorithm.PQ_X25519_MLKEM)
        Package.parse(good.to_bytes())

        def broken(change):
            document = copy.deepcopy(good.document)
            change(document)
            with self.assertRaises(CipherShareError):
                Package.parse(as_file(document))

        kem = lambda d: d['header']['kem']   # noqa: E731
        broken(lambda d: d['header'].__setitem__('version', 2))
        broken(lambda d: d['header'].__setitem__('version', 4))
        broken(lambda d: d['header'].__setitem__('version', 3.0))
        broken(lambda d: d['header'].__setitem__('encoding', 'utf-8'))
        broken(lambda d: d['header'].__setitem__('algorithm', Algorithm.AES))
        broken(lambda d: d['header'].__setitem__('algorithm', Algorithm.HYBRID))
        broken(lambda d: d['header'].pop('kem'))
        broken(lambda d: d['header'].__setitem__('kem', 'text'))
        broken(lambda d: kem(d).__setitem__('extra', 'AAAA'))
        broken(lambda d: kem(d).pop('nonce'))
        broken(lambda d: kem(d).__setitem__('mlkem_ct', flip(kem(d)['mlkem_ct'])[:-4]))
        broken(lambda d: kem(d).__setitem__('wrapped_key', kem(d)['wrapped_key'][:-4]))
        broken(lambda d: kem(d).__setitem__('x25519_eph', kem(d)['x25519_eph'][:-4]))
        broken(lambda d: kem(d).__setitem__('mlkem_ct', 'not base64!'))
        broken(lambda d: d['header'].pop('recipient_key'))
        broken(lambda d: d['header'].__setitem__('recipient_key', 'AB' * 32))   # must be lower-case hex
        broken(lambda d: d.pop('nonce'))
        broken(lambda d: d.__setitem__('tag', d['tag'][:-4]))

    def test_older_package_kinds_must_not_carry_a_key_block(self):
        aes = self.registry.get(Algorithm.AES)
        document = copy.deepcopy(aes.encrypt(b'hello', 'a.txt', Credentials(aes_key=AesKey.generate()))[0].document)
        document['header']['kem'] = self.make(Algorithm.PQ_MLKEM).header['kem']
        with self.assertRaises(CipherShareError):
            Package.parse(document)

    def test_long_unicode_filename_fits_the_header(self):
        name = '\U0001F512' * 116 + '.bin'           # 120 characters, 4 bytes each
        package = self.make(Algorithm.PQ_X25519_MLKEM, b'data', name)
        self.assertEqual(package.original_name, name)
        self.assertEqual(self.open(package.to_bytes())[0], b'data')

    def test_private_material_never_leaves(self):
        package = self.make(Algorithm.PQ_X25519_MLKEM).to_bytes()
        public_file = PublicKeyFile.to_bytes(self.alice.public)
        for secret in (self.alice.mlkem_seed, self.alice.x25519_private):
            for text in (secret.hex().encode(), flip.__globals__['Codec'].b64(secret).encode()):
                self.assertNotIn(text, package)
                self.assertNotIn(text, public_file)
        self.assertNotIn(self.alice.mlkem_seed.hex(), repr(self.alice))
        self.assertNotIn(str(list(self.alice.x25519_private)), repr(self.alice))

    def test_recipient_is_required_and_checked(self):
        engine = PostQuantumEngine(Algorithm.PQ_MLKEM)
        for credentials in (None, Credentials(), Credentials(recipient='alice.cspub'),
                            Credentials(recipient={'mlkem768': b'x'})):
            with self.assertRaisesRegex(CipherShareError, 'public key'):
                engine.encrypt(b'x', 'a.bin', credentials)
        for mlkem, x25519 in ((b'\x00' * 10, b'\x00' * 32), (b'\xff' * 1184, self.alice.public.x25519),
                              (self.alice.public.mlkem768, b'\x00' * 31), (None, None)):
            with self.assertRaisesRegex(CipherShareError, 'not a valid CipherShare public key'):
                PublicKey(mlkem, x25519)
        # An all-zero X25519 key would give a shared secret an attacker can predict.
        weak = PublicKey(self.alice.public.mlkem768, b'\x00' * 32)
        with self.assertRaises(CipherShareError):
            PostQuantumEngine(Algorithm.PQ_X25519_MLKEM).encrypt(b'x', 'a.bin', Credentials(recipient=weak))

    def test_a_key_pair_may_stand_in_for_its_public_key(self):
        package, _ = PostQuantumEngine().encrypt(b'self', 'a.bin', Credentials(recipient=self.alice))
        self.assertEqual(self.open(package)[0], b'self')

    def test_fingerprint_always_comes_from_the_key_bytes(self):
        key = PublicKey(self.alice.public.mlkem768, self.alice.public.x25519, 'Someone else',
                        ed25519=self.alice.public.ed25519, mldsa65=self.alice.public.mldsa65)
        self.assertEqual(key.fingerprint, self.alice.fingerprint)
        with self.assertRaises(TypeError):              # it cannot be supplied from outside
            PublicKey(key.mlkem768, key.x25519, 'x', '', self.bob.fingerprint)

    def test_envelope_binds_mode_and_recipient(self):
        file_key = os.urandom(32)
        block = FileKeyEnvelope.seal(Algorithm.PQ_X25519_MLKEM, self.alice.public, file_key)
        self.assertEqual(FileKeyEnvelope.open(Algorithm.PQ_X25519_MLKEM, self.alice, block), file_key)
        with self.assertRaises(CipherShareError):
            FileKeyEnvelope.open(Algorithm.PQ_X25519_MLKEM, self.bob, block)
        with self.assertRaises(CipherShareError):
            FileKeyEnvelope.open(Algorithm.PQ_MLKEM, self.alice, block)

    def test_verify_and_tamper_helpers(self):
        tamper = TamperTest(self.registry)
        for algorithm in Algorithm.POST_QUANTUM:
            engine = self.registry.get(algorithm)
            package = self.make(algorithm)
            self.assertGreaterEqual(engine.verify(package, self.as_alice), 0)
            for field in tamper.fields_for(package):
                with self.subTest(algorithm=algorithm, field=field):
                    result = tamper.run(package, field, self.as_alice)
                    self.assertTrue(result['rejected'])
                    self.assertNotEqual(result['tampered'].document, package.document)
            self.assertEqual(self.open(package)[0], self.payload)   # the original was not touched

    def test_classical_attack_tools_refuse_post_quantum_packages(self):
        with self.assertRaises(CipherShareError):
            self.make(Algorithm.PQ_MLKEM).ciphertext_text()


if __name__ == '__main__':
    unittest.main()
