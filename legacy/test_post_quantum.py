"""Tests for CipherShare's post-quantum modes and key files.

Run from this folder:

    python -m unittest -v test_post_quantum

Opening a private key file is deliberately slow (scrypt), so the whole run
takes a few seconds.
"""
import copy
import json
import os
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import CipherShare as cs  # noqa: E402

PASSPHRASE = 'test-only passphrase'


def flip(value: str, position: int = 0) -> str:
    """Base64 text with one bit changed in the byte at `position`."""
    data = bytearray(cs.unb64(value))
    data[position % len(data)] ^= 0x01
    return cs.b64(bytes(data))


def through_json(package):
    """What the receiver actually gets: the package as saved file bytes."""
    return json.dumps(package, ensure_ascii=False, indent=2).encode('utf-8')


@unittest.skipUnless(cs.PQ_SUPPORTED, 'the installed cryptography package has no ML-KEM')
class PostQuantumPackages(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.alice = cs.generate_identity('Alice')
        cls.bob = cs.generate_identity('Bob')
        cls.alice_public = cs.parse_public_key(
            json.dumps(cs.public_key_document(cls.alice)).encode('utf-8'))
        cls.payload = bytes(range(256)) * 8 + os.urandom(321)

    def make(self, method, data=None, name='photo.png'):
        package, _ = cs.make_package(self.payload if data is None else data, method, name,
                                     recipient_key=self.alice_public)
        return package

    def assert_rejected(self, package, private_key=None):
        with self.assertRaises(cs.CipherShareError):
            cs.decrypt_package(package, private_key=private_key or self.alice)

    def test_round_trip_any_bytes(self):
        for method in cs.PQ_METHODS:
            for data in (b'', b'\x00', self.payload, os.urandom(1024 * 1024)):
                with self.subTest(method=method, size=len(data)):
                    package = self.make(method, data)
                    self.assertEqual(package['header']['version'], 3)
                    self.assertEqual(package['header']['encoding'], 'binary')
                    recovered, timings = cs.decrypt_package(through_json(package), private_key=self.alice)
                    self.assertEqual(recovered, data)
                    self.assertIn('key_unlock_ms', timings)

    def test_every_package_is_different(self):
        for method in cs.PQ_METHODS:
            first, second = self.make(method), self.make(method)
            self.assertNotEqual(first['header']['kem']['mlkem_ct'], second['header']['kem']['mlkem_ct'])
            self.assertNotEqual(first['header']['kem']['wrapped_key'], second['header']['kem']['wrapped_key'])
            self.assertNotEqual(first['ciphertext'], second['ciphertext'])
            self.assertNotEqual(first['nonce'], second['nonce'])

    def test_combined_mode_carries_a_one_time_x25519_key(self):
        self.assertNotIn('x25519_eph', self.make(cs.PQ_MLKEM)['header']['kem'])
        first = self.make(cs.PQ_X25519_MLKEM)['header']['kem']['x25519_eph']
        second = self.make(cs.PQ_X25519_MLKEM)['header']['kem']['x25519_eph']
        self.assertEqual(len(cs.unb64(first)), 32)
        self.assertNotEqual(first, second)

    def test_wrong_private_key(self):
        for method in cs.PQ_METHODS:
            with self.assertRaisesRegex(cs.CipherShareError, 'different key pair'):
                cs.decrypt_package(self.make(method), private_key=self.bob)

    def test_wrong_key_with_rewritten_recipient(self):
        """Relabelling a package for Bob does not let Bob open it."""
        for method in cs.PQ_METHODS:
            package = self.make(method)
            package['header']['recipient_key'] = self.bob['fingerprint']
            self.assert_rejected(package, self.bob)
            self.assert_rejected(package, self.alice)

    def test_missing_private_key(self):
        for key in (None, {}, self.alice_public):
            with self.assertRaisesRegex(cs.CipherShareError, 'private key'):
                cs.decrypt_package(self.make(cs.PQ_MLKEM), private_key=key)

    def test_any_changed_field_is_rejected(self):
        for method in cs.PQ_METHODS:
            original = self.make(method)
            self.assertEqual(cs.decrypt_package(original, private_key=self.alice)[0], self.payload)
            changes = {
                'ciphertext': lambda p: p.__setitem__('ciphertext', flip(p['ciphertext'], 7)),
                'tag': lambda p: p.__setitem__('tag', flip(p['tag'])),
                'nonce': lambda p: p.__setitem__('nonce', flip(p['nonce'])),
                'name': lambda p: p['header'].__setitem__('original_name', 'other.png'),
                'created': lambda p: p['header'].__setitem__('created_utc', '2001-01-01T00:00:00+00:00'),
                'notes': lambda p: p['header'].__setitem__('notes', 'changed'),
                'size': lambda p: p['header'].__setitem__('original_bytes', len(self.payload) + 1),
                'recipient': lambda p: p['header'].__setitem__('recipient_key', 'ab' * 32),
                'kem first byte': lambda p: p['header']['kem'].__setitem__(
                    'mlkem_ct', flip(p['header']['kem']['mlkem_ct'], 0)),
                'kem middle byte': lambda p: p['header']['kem'].__setitem__(
                    'mlkem_ct', flip(p['header']['kem']['mlkem_ct'], 500)),
                'kem last byte': lambda p: p['header']['kem'].__setitem__(
                    'mlkem_ct', flip(p['header']['kem']['mlkem_ct'], -1)),
                'wrap nonce': lambda p: p['header']['kem'].__setitem__(
                    'nonce', flip(p['header']['kem']['nonce'])),
                'wrapped key': lambda p: p['header']['kem'].__setitem__(
                    'wrapped_key', flip(p['header']['kem']['wrapped_key'], 20)),
            }
            if method == cs.PQ_X25519_MLKEM:
                changes['x25519 one-time key'] = lambda p: p['header']['kem'].__setitem__(
                    'x25519_eph', flip(p['header']['kem']['x25519_eph'], 5))
            for label, change in changes.items():
                with self.subTest(method=method, changed=label):
                    package = copy.deepcopy(original)
                    change(package)
                    self.assert_rejected(package)
                    self.assert_rejected(through_json(package))

    def test_modes_cannot_be_swapped(self):
        """A combined package must not open as an ML-KEM-only one, or the reverse."""
        combined = self.make(cs.PQ_X25519_MLKEM)
        downgraded = copy.deepcopy(combined)
        downgraded['header']['algorithm'] = cs.PQ_MLKEM
        self.assert_rejected(downgraded)                      # leftover X25519 field
        del downgraded['header']['kem']['x25519_eph']
        self.assert_rejected(downgraded)                      # well-formed, wrong keys
        upgraded = self.make(cs.PQ_MLKEM)
        upgraded['header']['algorithm'] = cs.PQ_X25519_MLKEM
        self.assert_rejected(upgraded)                        # missing X25519 field
        upgraded['header']['kem']['x25519_eph'] = combined['header']['kem']['x25519_eph']
        self.assert_rejected(upgraded)

    def test_key_blocks_cannot_be_transplanted(self):
        first, second = self.make(cs.PQ_X25519_MLKEM), self.make(cs.PQ_X25519_MLKEM)
        first['header']['kem'] = second['header']['kem']
        self.assert_rejected(first)

    def test_malformed_packages(self):
        good = self.make(cs.PQ_X25519_MLKEM)
        cs.parse_package(good)

        def broken(change):
            package = copy.deepcopy(good)
            change(package)
            with self.assertRaises(cs.CipherShareError):
                cs.parse_package(through_json(package))

        broken(lambda p: p['header'].__setitem__('version', 2))
        broken(lambda p: p['header'].__setitem__('version', 4))
        broken(lambda p: p['header'].__setitem__('version', 3.0))
        broken(lambda p: p['header'].__setitem__('version', True))
        broken(lambda p: p['header'].__setitem__('encoding', 'utf-8'))
        broken(lambda p: p['header'].__setitem__('algorithm', cs.AES))
        broken(lambda p: p['header'].__setitem__('algorithm', cs.HYBRID))
        broken(lambda p: p['header'].pop('kem'))
        broken(lambda p: p['header'].__setitem__('kem', 'text'))
        broken(lambda p: p['header']['kem'].__setitem__('extra', 'AAAA'))
        broken(lambda p: p['header']['kem'].pop('nonce'))
        broken(lambda p: p['header']['kem'].__setitem__('mlkem_ct', cs.b64(b'\x00' * 1087)))
        broken(lambda p: p['header']['kem'].__setitem__('wrapped_key', cs.b64(b'\x00' * 47)))
        broken(lambda p: p['header']['kem'].__setitem__('x25519_eph', cs.b64(b'\x00' * 31)))
        broken(lambda p: p['header']['kem'].__setitem__('mlkem_ct', 'not base64!'))
        broken(lambda p: p['header'].pop('recipient_key'))
        broken(lambda p: p['header'].__setitem__('recipient_key', 'AB' * 32))   # must be lower-case hex
        broken(lambda p: p.pop('nonce'))
        broken(lambda p: p.__setitem__('tag', cs.b64(b'\x00' * 15)))

    def test_older_package_kinds_must_not_carry_a_key_block(self):
        aes_key = cs.new_aes_key()
        package, _ = cs.make_package(b'hello', cs.AES, 'a.txt', aes_key=aes_key)
        package['header']['kem'] = self.make(cs.PQ_MLKEM)['header']['kem']
        with self.assertRaises(cs.CipherShareError):
            cs.parse_package(package)

    def test_long_unicode_filename_fits_the_header(self):
        name = '\U0001F512' * 116 + '.bin'           # 120 characters, 4 bytes each
        package = self.make(cs.PQ_X25519_MLKEM, b'data', name)
        self.assertEqual(package['header']['original_name'], name)
        self.assertEqual(cs.decrypt_package(through_json(package), private_key=self.alice)[0], b'data')

    def test_private_material_never_leaves(self):
        package = through_json(self.make(cs.PQ_X25519_MLKEM))
        public_file = json.dumps(cs.public_key_document(self.alice)).encode('utf-8')
        for secret in (self.alice['mlkem_seed'], self.alice['x25519_private']):
            for text in (cs.b64(secret).encode(), secret.hex().encode()):
                self.assertNotIn(text, package)
                self.assertNotIn(text, public_file)
        self.assertNotIn('mlkem_seed', cs.public_part(self.alice))

    def test_recipient_key_is_checked_before_use(self):
        with self.assertRaisesRegex(cs.CipherShareError, 'public key'):
            cs.make_package(b'x', cs.PQ_MLKEM, 'a.bin')
        for bad in ({'mlkem768': b'\x00' * 10, 'x25519': b'\x00' * 32},
                    {'mlkem768': b'\xff' * 1184, 'x25519': self.alice['x25519']},
                    {'x25519': self.alice['x25519']}):
            with self.assertRaises(cs.CipherShareError):
                cs.make_package(b'x', cs.PQ_MLKEM, 'a.bin', recipient_key=bad)
        # An all-zero X25519 key would give a shared secret an attacker can predict.
        weak = {'mlkem768': self.alice['mlkem768'], 'x25519': b'\x00' * 32}
        with self.assertRaises(cs.CipherShareError):
            cs.make_package(b'x', cs.PQ_X25519_MLKEM, 'a.bin', recipient_key=weak)

    def test_a_forged_fingerprint_in_the_key_record_is_ignored(self):
        forged = dict(self.alice_public, fingerprint=self.bob['fingerprint'])
        package, _ = cs.make_package(b'x', cs.PQ_MLKEM, 'a.bin', recipient_key=forged)
        self.assertEqual(package['header']['recipient_key'], self.alice['fingerprint'])

    def test_verify_and_tamper_helpers(self):
        for method in cs.PQ_METHODS:
            package = self.make(method)
            self.assertGreaterEqual(cs.verify_only(package, private_key=self.alice), 0)
            for field in ('ciphertext', 'tag', 'header', 'kem'):
                with self.subTest(method=method, field=field):
                    with self.assertRaises(cs.CipherShareError):
                        cs.verify_only(cs.make_tampered_copy(package, field), private_key=self.alice)

    def test_classical_attack_tools_refuse_post_quantum_packages(self):
        with self.assertRaises(cs.CipherShareError):
            cs.get_ciphertext(self.make(cs.PQ_MLKEM))

    def test_benchmark_covers_all_engines(self):
        results = cs.run_benchmark('The quick brown fox jumps over the lazy dog. '.encode() * 20, repeat=1)
        self.assertEqual(set(results), {cs.HYBRID, cs.AES, *cs.PQ_METHODS})
        for method in cs.PQ_METHODS:
            self.assertGreater(results[method]['key_wrap_median_ms'], 0)
            self.assertGreater(results[method]['key_unlock_median_ms'], 0)
            self.assertGreater(results[method]['package_bytes'], results[cs.AES]['package_bytes'])


@unittest.skipUnless(cs.PQ_SUPPORTED, 'the installed cryptography package has no ML-KEM')
class KeyFiles(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.identity = cs.generate_identity('  Alice   Example ')
        cls.private_document = cs.private_key_document(cls.identity, PASSPHRASE)
        cls.public_document = cs.public_key_document(cls.identity)

    def test_owner_name_is_tidied(self):
        self.assertEqual(self.identity['owner'], 'Alice Example')
        for bad in ('', '   ', 'x' * 61, 'line\x00break'):
            with self.assertRaises(cs.CipherShareError):
                cs.generate_identity(bad)

    def test_key_sizes(self):
        self.assertEqual(len(self.identity['mlkem768']), 1184)
        self.assertEqual(len(self.identity['x25519']), 32)
        self.assertEqual(len(self.identity['mlkem_seed']), 64)
        self.assertRegex(self.identity['fingerprint'], r'^[0-9a-f]{64}$')

    def test_fingerprint_format(self):
        shown = cs.format_fingerprint(self.identity['fingerprint'])
        self.assertEqual(shown.replace(' ', '').replace('\n', '').lower(), self.identity['fingerprint'])
        self.assertEqual(len(shown.splitlines()), 2)
        other = cs.generate_identity('Alice Example')
        self.assertNotEqual(other['fingerprint'], self.identity['fingerprint'])

    def test_public_key_round_trip(self):
        key = cs.parse_public_key(json.dumps(self.public_document).encode('utf-8'))
        self.assertEqual(key, cs.public_part(self.identity))

    def test_private_key_round_trip(self):
        opened = cs.open_private_key(json.dumps(self.private_document).encode('utf-8'), PASSPHRASE)
        self.assertEqual(opened, self.identity)

    def test_private_key_file_holds_no_plain_secret(self):
        text = json.dumps(self.private_document)
        for secret in (self.identity['mlkem_seed'], self.identity['x25519_private']):
            self.assertNotIn(cs.b64(secret), text)
            self.assertNotIn(secret.hex(), text)

    def test_wrong_passphrase(self):
        for wrong in (PASSPHRASE + ' ', PASSPHRASE.upper(), 'x'):
            with self.assertRaisesRegex(cs.CipherShareError, 'Wrong passphrase'):
                cs.open_private_key(self.private_document, wrong)
        with self.assertRaisesRegex(cs.CipherShareError, 'Enter the passphrase'):
            cs.open_private_key(self.private_document, '')

    def test_passphrase_rules_when_creating(self):
        for bad in ('', 'short', None, 'x' * 257):
            with self.assertRaises(cs.CipherShareError):
                cs.private_key_document(self.identity, bad)

    def test_passphrase_typed_two_ways_is_the_same(self):
        composed, decomposed = 'caf\u00e9 secret', 'cafe\u0301 secret'
        document = cs.private_key_document(self.identity, composed)
        self.assertEqual(cs.open_private_key(document, decomposed)['fingerprint'],
                         self.identity['fingerprint'])

    def test_changed_private_key_file_is_rejected(self):
        def broken(change):
            document = copy.deepcopy(self.private_document)
            change(document)
            with self.assertRaises(cs.CipherShareError):
                cs.open_private_key(json.dumps(document).encode('utf-8'), PASSPHRASE)

        broken(lambda d: d.__setitem__('sealed', flip(d['sealed'], 3)))
        broken(lambda d: d.__setitem__('nonce', flip(d['nonce'])))
        broken(lambda d: d.__setitem__('fingerprint', 'ab' * 32))
        broken(lambda d: d['kdf'].__setitem__('salt', flip(d['kdf']['salt'])))
        broken(lambda d: d.__setitem__('version', 2))
        broken(lambda d: d.__setitem__('magic', 'SOMETHING-ELSE'))
        broken(lambda d: d.pop('kdf'))
        broken(lambda d: d.__setitem__('sealed', cs.b64(b'\x00' * 10)))

    def test_hostile_kdf_settings_are_refused_at_once(self):
        """A key file must not be able to ask for gigabytes of memory."""
        for name, value in (('n', 2 ** 30), ('n', 2 ** 14), ('n', 131072.0), ('r', 1024), ('p', 64),
                            ('name', 'pbkdf2')):
            document = copy.deepcopy(self.private_document)
            document['kdf'][name] = value
            started = time.perf_counter()
            with self.assertRaisesRegex(cs.CipherShareError, 'protection settings'):
                cs.open_private_key(document, PASSPHRASE)
            self.assertLess(time.perf_counter() - started, 0.05)

    def test_key_files_are_not_interchangeable(self):
        with self.assertRaisesRegex(cs.CipherShareError, 'PRIVATE key file'):
            cs.parse_public_key(json.dumps(self.private_document).encode('utf-8'))
        with self.assertRaisesRegex(cs.CipherShareError, 'PUBLIC key file'):
            cs.open_private_key(json.dumps(self.public_document).encode('utf-8'), PASSPHRASE)

    def test_bad_public_key_files(self):
        for bad in (b'', b'not json', b'[]', b'{}', b'\xff\xfe', b'x' * (cs.MAX_KEY_FILE_BYTES + 1)):
            with self.assertRaises(cs.CipherShareError):
                cs.parse_public_key(bad)

        def broken(change):
            document = copy.deepcopy(self.public_document)
            change(document)
            with self.assertRaises(cs.CipherShareError):
                cs.parse_public_key(json.dumps(document).encode('utf-8'))

        broken(lambda d: d.__setitem__('mlkem768', cs.b64(b'\x00' * 1183)))
        broken(lambda d: d.__setitem__('mlkem768', cs.b64(b'\xff' * 1184)))
        broken(lambda d: d.__setitem__('x25519', cs.b64(b'\x00' * 33)))
        broken(lambda d: d.pop('x25519'))
        broken(lambda d: d.__setitem__('owner', ''))
        broken(lambda d: d.__setitem__('version', 9))

    def test_a_changed_public_key_changes_the_fingerprint(self):
        document = copy.deepcopy(self.public_document)
        document['x25519'] = flip(document['x25519'], 4)
        self.assertNotEqual(cs.parse_public_key(document)['fingerprint'], self.identity['fingerprint'])

    def test_files_on_disk(self):
        import tempfile
        with tempfile.TemporaryDirectory() as folder:
            public_path = os.path.join(folder, 'alice.cspub')
            private_path = os.path.join(folder, 'alice.cskey')
            cs.save_key_file(public_path, self.public_document)
            cs.save_key_file(private_path, self.private_document)
            with self.assertRaises(FileExistsError):          # never overwrite a key
                cs.save_key_file(private_path, self.private_document)
            with self.assertRaisesRegex(cs.CipherShareError, 'not found'):
                cs.load_public_key(os.path.join(folder, 'missing.cspub'))
            with self.assertRaisesRegex(cs.CipherShareError, 'not found'):
                cs.load_private_key(os.path.join(folder, 'missing.cskey'), PASSPHRASE)
            public = cs.load_public_key(public_path)
            private = cs.load_private_key(private_path, PASSPHRASE)
            package, _ = cs.make_package(b'\x89PNG\r\n', cs.PQ_X25519_MLKEM, 'p.png', recipient_key=public)
            self.assertEqual(cs.decrypt_package(package, private_key=private)[0], b'\x89PNG\r\n')


class OlderModesStillWork(unittest.TestCase):
    """The post-quantum work must not change the classical or AES packages."""

    def setUp(self):
        self.keys = cs.new_classical_keys()
        self.aes_key = cs.new_aes_key()
        self.text = 'Hello, wörld! The quick brown fox.\r\nSecond line.\n'.encode('utf-8')

    def options(self):
        return dict(shift=self.keys['shift'], vigenere_key=self.keys['vigenere'],
                    transposition_key=self.keys['transposition'], hmac_key=self.keys['hmac'],
                    aes_key=self.aes_key)

    def test_round_trips_and_versions(self):
        for method, version in ((cs.HYBRID, 2), (cs.CAESAR, 2), (cs.VIGENERE, 2), (cs.AES, 1)):
            with self.subTest(method=method):
                package, _ = cs.make_package(self.text, method, 'note.txt', **self.options())
                self.assertEqual(package['header']['version'], version)
                self.assertEqual(package['header']['encoding'], 'utf-8')
                self.assertNotIn('kem', package['header'])
                recovered, _ = cs.decrypt_package(through_json(package), hmac_key=self.keys['hmac'],
                                                  aes_key=self.aes_key)
                self.assertEqual(recovered, self.text)

    def test_text_only_modes_still_refuse_binary(self):
        for method in (cs.HYBRID, cs.CAESAR, cs.VIGENERE, cs.AES):
            with self.assertRaisesRegex(cs.CipherShareError, 'UTF-8'):
                cs.make_package(b'\xff\xfe\x00binary', method, 'a.bin', **self.options())

    def test_tampering_is_still_rejected(self):
        for method in (cs.HYBRID, cs.AES):
            package, _ = cs.make_package(self.text, method, 'note.txt', **self.options())
            for field in ('ciphertext', 'tag', 'header'):
                with self.assertRaises(cs.CipherShareError):
                    cs.decrypt_package(cs.make_tampered_copy(package, field),
                                       hmac_key=self.keys['hmac'], aes_key=self.aes_key)
            with self.assertRaisesRegex(cs.CipherShareError, 'post-quantum'):
                cs.make_tampered_copy(package, 'kem')

    def test_unknown_method(self):
        with self.assertRaises(cs.CipherShareError):
            cs.make_package(self.text, 'ROT13', 'a.txt')


if __name__ == '__main__':
    unittest.main(verbosity=2)
