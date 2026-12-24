"""Key pairs and the .cspub / .cskey formats."""
import copy
import json
import time
import unittest

from ciphershare import CipherShareError, Limits
from ciphershare.keys import (KeyPair, Passphrase, PostQuantumSupport, PrivateKeyFile, PublicKey,
                              PublicKeyFile)

from .support import PASSPHRASE, as_file, flip


@unittest.skipUnless(PostQuantumSupport.available, 'the installed cryptography package has no ML-KEM')
class KeyFileTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key_pair = KeyPair.generate('  Alice   Example ')
        cls.private_document = PrivateKeyFile.seal(cls.key_pair, PASSPHRASE)
        cls.public_document = PublicKeyFile.to_document(cls.key_pair.public)

    def test_owner_name_is_tidied(self):
        self.assertEqual(self.key_pair.owner, 'Alice Example')
        for bad in ('', '   ', 'x' * 61, 'line\x00break', None):
            with self.assertRaises(CipherShareError):
                KeyPair.generate(bad)

    def test_key_sizes(self):
        self.assertEqual(len(self.key_pair.public.mlkem768), 1184)
        self.assertEqual(len(self.key_pair.public.x25519), 32)
        self.assertEqual(len(self.key_pair.mlkem_seed), 64)
        self.assertRegex(self.key_pair.fingerprint, r'^[0-9a-f]{64}$')

    def test_fingerprint_format(self):
        shown = self.key_pair.public.formatted_fingerprint()
        self.assertEqual(shown.replace(' ', '').replace('\n', '').lower(), self.key_pair.fingerprint)
        self.assertEqual(len(shown.splitlines()), 2)
        self.assertNotEqual(KeyPair.generate('Alice Example').fingerprint, self.key_pair.fingerprint)

    def test_public_key_round_trip(self):
        for source in (as_file(self.public_document), json.dumps(self.public_document),
                       self.public_document, PublicKeyFile.to_bytes(self.key_pair.public)):
            self.assertEqual(PublicKeyFile.parse(source), self.key_pair.public)

    def test_private_key_round_trip(self):
        opened = PrivateKeyFile.open(as_file(self.private_document), PASSPHRASE)
        self.assertEqual(opened, self.key_pair)
        self.assertEqual(PrivateKeyFile.describe(self.private_document),
                         {'owner': 'Alice Example', 'created_utc': self.key_pair.public.created_utc,
                          'fingerprint': self.key_pair.fingerprint})

    def test_private_key_file_holds_no_plain_secret(self):
        text = json.dumps(self.private_document)
        for secret in (self.key_pair.mlkem_seed, self.key_pair.x25519_private):
            self.assertNotIn(secret.hex(), text)
            self.assertNotIn(flip.__globals__['Codec'].b64(secret), text)

    def test_wrong_passphrase(self):
        for wrong in (PASSPHRASE + ' ', PASSPHRASE.upper(), 'x'):
            with self.assertRaisesRegex(CipherShareError, 'Wrong passphrase'):
                PrivateKeyFile.open(self.private_document, wrong)
        for missing in ('', None):
            with self.assertRaisesRegex(CipherShareError, 'Enter the passphrase'):
                PrivateKeyFile.open(self.private_document, missing)

    def test_passphrase_rules_when_creating(self):
        for bad in ('', 'short', None, 'x' * 257):
            with self.assertRaises(CipherShareError):
                PrivateKeyFile.seal(self.key_pair, bad)
        self.assertEqual(Passphrase.MIN_CHARS, 8)

    def test_passphrase_typed_two_ways_is_the_same(self):
        composed, decomposed = 'caf\u00e9 secret', 'cafe\u0301 secret'
        document = PrivateKeyFile.seal(self.key_pair, composed)
        self.assertEqual(PrivateKeyFile.open(document, decomposed).fingerprint, self.key_pair.fingerprint)

    def test_changed_private_key_file_is_rejected(self):
        def broken(change):
            document = copy.deepcopy(self.private_document)
            change(document)
            with self.assertRaises(CipherShareError):
                PrivateKeyFile.open(as_file(document), PASSPHRASE)

        broken(lambda d: d.__setitem__('sealed', flip(d['sealed'], 3)))
        broken(lambda d: d.__setitem__('nonce', flip(d['nonce'])))
        broken(lambda d: d.__setitem__('fingerprint', 'ab' * 32))
        broken(lambda d: d['kdf'].__setitem__('salt', flip(d['kdf']['salt'])))
        broken(lambda d: d.__setitem__('version', 3 - d['version']))   # the other supported version
        broken(lambda d: d.__setitem__('version', 9))
        broken(lambda d: d.__setitem__('magic', 'SOMETHING-ELSE'))
        broken(lambda d: d.pop('kdf'))
        broken(lambda d: d.__setitem__('sealed', d['sealed'][:20]))
        broken(lambda d: d.__setitem__('owner', ''))

    def test_hostile_kdf_settings_are_refused_at_once(self):
        """A key file must not be able to ask for gigabytes of memory."""
        for name, value in (('n', 2 ** 30), ('n', 2 ** 14), ('n', 131072.0), ('r', 1024), ('p', 64),
                            ('name', 'pbkdf2')):
            document = copy.deepcopy(self.private_document)
            document['kdf'][name] = value
            started = time.perf_counter()
            with self.assertRaisesRegex(CipherShareError, 'protection settings'):
                PrivateKeyFile.open(document, PASSPHRASE)
            self.assertLess(time.perf_counter() - started, 0.05)
            with self.assertRaises(CipherShareError):
                PrivateKeyFile.describe(document)

    def test_key_files_are_not_interchangeable(self):
        with self.assertRaisesRegex(CipherShareError, 'PRIVATE key file'):
            PublicKeyFile.parse(as_file(self.private_document))
        with self.assertRaisesRegex(CipherShareError, 'PUBLIC key file'):
            PrivateKeyFile.open(as_file(self.public_document), PASSPHRASE)

    def test_bad_public_key_files(self):
        for bad in (b'', b'not json', b'[]', b'{}', b'\xff\xfe', 5, None,
                    b'x' * (Limits.MAX_KEY_FILE_BYTES + 1)):
            with self.assertRaises(CipherShareError):
                PublicKeyFile.parse(bad)

        def broken(change):
            document = copy.deepcopy(self.public_document)
            change(document)
            with self.assertRaises(CipherShareError):
                PublicKeyFile.parse(as_file(document))

        broken(lambda d: d.__setitem__('mlkem768', d['mlkem768'][:-4]))
        broken(lambda d: d.__setitem__('mlkem768', flip.__globals__['Codec'].b64(b'\xff' * 1184)))
        broken(lambda d: d.__setitem__('x25519', d['x25519'] + 'AAAA'))
        broken(lambda d: d.pop('x25519'))
        broken(lambda d: d.__setitem__('owner', ''))
        broken(lambda d: d.__setitem__('version', 9))

    def test_a_changed_public_key_changes_the_fingerprint(self):
        document = copy.deepcopy(self.public_document)
        document['x25519'] = flip(document['x25519'], 4)
        self.assertNotEqual(PublicKeyFile.parse(document).fingerprint, self.key_pair.fingerprint)

    def test_format_fingerprint_helper(self):
        self.assertEqual(PublicKey.format_fingerprint('ab' * 32, ' / ').count(' / '), 1)
        self.assertTrue(PublicKey.format_fingerprint('ab' * 32).startswith('ABAB ABAB'))


if __name__ == '__main__':
    unittest.main()
