"""The folder-backed key store."""
import shutil
import tempfile
import unittest
from pathlib import Path

from ciphershare import CipherShareError
from ciphershare.keys import (KeyPair, KeyStore, PostQuantumSupport, PrivateKeyFile, PublicKeyFile)

from .support import PASSPHRASE


@unittest.skipUnless(PostQuantumSupport.available, 'the installed cryptography package has no ML-KEM')
class KeyStoreTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._scrypt = PrivateKeyFile.SCRYPT_N
        PrivateKeyFile.SCRYPT_N = 2 ** 15            # the lightest allowed setting keeps tests quick
        cls.alice = KeyPair.generate('Alice')
        cls.bob = KeyPair.generate('Bob')

    @classmethod
    def tearDownClass(cls):
        PrivateKeyFile.SCRYPT_N = cls._scrypt

    def setUp(self):
        self.folder = Path(tempfile.mkdtemp(prefix='ciphershare-test-'))
        self.addCleanup(shutil.rmtree, self.folder, ignore_errors=True)
        self.store = KeyStore(self.folder / 'store')

    def test_empty_store(self):
        self.assertEqual(self.store.key_pairs(), [])
        self.assertEqual(self.store.contacts(), [])
        self.assertIsNone(self.store.find_public('ab' * 32))
        self.assertFalse(self.store.is_verified('ab' * 32))
        self.assertFalse((self.folder / 'store').exists())      # nothing is created just by looking

    def test_add_and_unlock_key_pair(self):
        public = self.store.add_key_pair(self.alice, PASSPHRASE)
        self.assertEqual(public, self.alice.public)
        self.assertEqual(self.store.key_pairs(), [self.alice.public])
        self.assertTrue(self.store.is_own(self.alice.fingerprint))
        self.assertTrue(self.store.is_verified(self.alice.fingerprint))
        self.assertEqual(self.store.unlock(self.alice.fingerprint, PASSPHRASE), self.alice)
        with self.assertRaisesRegex(CipherShareError, 'Wrong passphrase'):
            self.store.unlock(self.alice.fingerprint, 'not the passphrase')
        with self.assertRaisesRegex(CipherShareError, 'No private key'):
            self.store.unlock(self.bob.fingerprint, PASSPHRASE)

    def test_private_keys_are_stored_sealed(self):
        self.store.add_key_pair(self.alice, PASSPHRASE)
        for path in (self.folder / 'store').rglob('*'):
            if path.is_file():
                data = path.read_bytes()
                self.assertNotIn(self.alice.mlkem_seed.hex().encode(), data)
                self.assertNotIn(PASSPHRASE.encode(), data)

    def test_the_same_key_pair_is_not_saved_twice(self):
        self.store.add_key_pair(self.alice, PASSPHRASE)
        with self.assertRaisesRegex(CipherShareError, 'already saved'):
            self.store.add_key_pair(self.alice, PASSPHRASE)
        self.assertEqual(len(self.store.key_pairs()), 1)

    def test_import_key_pair_needs_the_passphrase(self):
        sealed = PrivateKeyFile.to_bytes(self.bob, PASSPHRASE)
        with self.assertRaisesRegex(CipherShareError, 'Wrong passphrase'):
            self.store.import_key_pair(sealed, 'a wrong passphrase')
        self.assertEqual(self.store.key_pairs(), [])
        self.assertEqual(self.store.import_key_pair(sealed, PASSPHRASE), self.bob.public)
        self.assertEqual(self.store.private_document(self.bob.fingerprint), sealed)
        self.assertEqual(self.store.unlock(self.bob.fingerprint, PASSPHRASE), self.bob)

    def test_contacts_and_verification(self):
        contact = self.store.add_contact(self.bob.public)
        self.assertFalse(contact.verified)
        self.assertEqual(self.store.add_contact(self.bob.public).public, self.bob.public)   # no duplicate
        self.assertEqual(len(self.store.contacts()), 1)
        self.assertEqual(self.store.find_public(self.bob.fingerprint), self.bob.public)
        self.assertFalse(self.store.is_verified(self.bob.fingerprint))
        self.store.set_verified(self.bob.fingerprint, True)
        self.assertTrue(self.store.contacts()[0].verified)
        self.assertTrue(KeyStore(self.folder / 'store').is_verified(self.bob.fingerprint))   # it persists
        self.store.set_verified(self.bob.fingerprint, False)
        self.assertFalse(self.store.is_verified(self.bob.fingerprint))
        with self.assertRaisesRegex(CipherShareError, 'Unknown contact'):
            self.store.set_verified(self.alice.fingerprint, True)

    def test_removing(self):
        self.store.add_key_pair(self.alice, PASSPHRASE)
        self.store.add_contact(self.bob.public)
        self.store.set_verified(self.bob.fingerprint, True)
        self.store.remove_contact(self.bob.fingerprint)
        self.assertEqual(self.store.contacts(), [])
        self.assertFalse(self.store.is_verified(self.bob.fingerprint))
        with self.assertRaises(CipherShareError):
            self.store.remove_contact(self.bob.fingerprint)
        self.store.remove_key_pair(self.alice.fingerprint)
        self.assertEqual(self.store.key_pairs(), [])
        with self.assertRaises(CipherShareError):
            self.store.remove_key_pair(self.alice.fingerprint)

    def test_stray_and_mismatched_files_are_ignored(self):
        self.store.add_key_pair(self.alice, PASSPHRASE)
        keys = self.folder / 'store' / 'keys'
        contacts = self.folder / 'store' / 'contacts'
        contacts.mkdir(parents=True)
        (contacts / 'rubbish.cspub').write_bytes(b'not a key')
        (contacts / 'huge.cspub').write_bytes(b'x' * 100000)
        (contacts / 'notes.txt').write_text('hello')
        # A public key file next to somebody else's private key file must not be listed as a pair.
        (keys / 'mallory.cspub').write_bytes(PublicKeyFile.to_bytes(self.bob.public))
        (keys / 'mallory.cskey').write_bytes(PrivateKeyFile.to_bytes(self.alice, PASSPHRASE))
        (keys / 'lonely.cspub').write_bytes(PublicKeyFile.to_bytes(self.bob.public))
        (self.folder / 'store' / 'verified.json').write_text('{"not": "a list"')
        self.assertEqual(self.store.key_pairs(), [self.alice.public])
        self.assertEqual(self.store.contacts(), [])
        self.assertFalse(self.store.is_verified(self.bob.fingerprint))

    def test_file_names_cannot_leave_the_store(self):
        evil = KeyPair.generate('..\\..\\evil/../name')
        self.store.add_key_pair(evil, PASSPHRASE)
        self.store.add_contact(KeyPair.generate('../../up').public)
        files = [p for p in self.folder.rglob('*') if p.is_file()]
        self.assertEqual(len(files), 3)
        for path in files:
            self.assertIn(self.folder / 'store', path.parents)
            self.assertRegex(path.name, r'^[A-Za-z0-9_]+\.(cskey|cspub)$')


if __name__ == '__main__':
    unittest.main()
