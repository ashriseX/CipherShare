"""Signing keys, signed packages, and what the interface is told about a signature."""
import base64
import copy
import json
import os
import unittest
from unittest import mock

from ciphershare import Algorithm, CipherShareError
from ciphershare.analysis import TamperTest
from ciphershare.codec import Codec
from ciphershare.engines import Credentials, EngineRegistry, PackageSignature
from ciphershare.keys import (AesKey, KeyDocument, KeyPair, PostQuantumSupport, PrivateKeyFile, PublicKey,
                              PublicKeyFile)
from ciphershare.packages import Package

from .support import PASSPHRASE, as_file, flip, load_fixture
from .test_web import ServerTestCase

NEEDS_SIGNING = unittest.skipUnless(PostQuantumSupport.signing_available,
                                    'the installed cryptography package has no ML-DSA')


@NEEDS_SIGNING
class SigningKeyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._scrypt = PrivateKeyFile.SCRYPT_N
        PrivateKeyFile.SCRYPT_N = 2 ** 15
        cls.alice = KeyPair.generate('Alice')
        cls.old = KeyPair.generate('Old Key', signing=False)

    @classmethod
    def tearDownClass(cls):
        PrivateKeyFile.SCRYPT_N = cls._scrypt

    def test_a_new_key_pair_can_sign(self):
        self.assertTrue(self.alice.can_sign and self.alice.public.has_signing_keys)
        self.assertEqual(len(self.alice.public.ed25519), 32)
        self.assertEqual(len(self.alice.public.mldsa65), 1952)
        self.assertEqual((len(self.alice.ed25519_private), len(self.alice.mldsa_seed)), (32, 32))
        ed25519, mldsa65 = self.alice.sign(b'message')
        self.assertEqual((len(ed25519), len(mldsa65)), (64, 3309))
        self.assertTrue(self.alice.public.verifies(b'message', ed25519, mldsa65))

    def test_both_signatures_are_needed(self):
        ed25519, mldsa65 = self.alice.sign(b'message')
        other_ed25519, other_mldsa65 = KeyPair.generate('Mallory').sign(b'message')
        public = self.alice.public
        self.assertFalse(public.verifies(b'messagE', ed25519, mldsa65))
        self.assertFalse(public.verifies(b'message', other_ed25519, mldsa65))    # only ML-DSA is genuine
        self.assertFalse(public.verifies(b'message', ed25519, other_mldsa65))    # only Ed25519 is genuine
        self.assertFalse(public.verifies(b'message', b'', mldsa65))
        self.assertFalse(public.verifies(b'message', ed25519, mldsa65[:-1]))
        self.assertFalse(public.verifies(b'message', None, None))
        self.assertFalse(self.old.public.verifies(b'message', ed25519, mldsa65))

    def test_key_pairs_from_before_signing_still_work_but_cannot_sign(self):
        self.assertFalse(self.old.can_sign)
        self.assertEqual((self.old.public.ed25519, self.old.ed25519_private, self.old.mldsa_seed), (b'', b'', b''))
        with self.assertRaisesRegex(CipherShareError, 'before signing was added'):
            self.old.sign(b'message')
        # its fingerprint and both of its files are exactly what the earlier versions made
        self.assertEqual(self.old.fingerprint, PublicKey.fingerprint_of(self.old.public.mlkem768,
                                                                        self.old.public.x25519))
        document = PublicKeyFile.to_document(self.old.public)
        self.assertEqual(document['version'], 1)
        self.assertEqual(set(document), {'magic', 'version', 'owner', 'created_utc', 'mlkem768', 'x25519'})
        sealed = PrivateKeyFile.seal(self.old, PASSPHRASE)
        self.assertEqual(sealed['version'], 1)
        self.assertEqual(len(Codec.unb64(sealed['sealed'])), 64 + 32 + 16)
        self.assertEqual(PrivateKeyFile.open(sealed, PASSPHRASE), self.old)
        fixture = load_fixture()
        self.assertFalse(PublicKeyFile.parse(fixture['public_key_file']).has_signing_keys)
        self.assertFalse(PrivateKeyFile.open(fixture['private_key_file'], fixture['passphrase']).can_sign)

    def test_key_files_round_trip_with_the_signing_keys(self):
        document = PublicKeyFile.to_document(self.alice.public)
        self.assertEqual(document['version'], KeyDocument.SIGNING_VERSION)
        for source in (as_file(document), json.dumps(document), document):
            self.assertEqual(PublicKeyFile.parse(source), self.alice.public)
        sealed = PrivateKeyFile.seal(self.alice, PASSPHRASE)
        self.assertEqual(sealed['version'], KeyDocument.SIGNING_VERSION)
        opened = PrivateKeyFile.open(as_file(sealed), PASSPHRASE)
        self.assertEqual(opened, self.alice)
        self.assertTrue(self.alice.public.verifies(b'm', *opened.sign(b'm')))

    def test_signing_secrets_never_leave_in_the_clear(self):
        files = (json.dumps(PrivateKeyFile.seal(self.alice, PASSPHRASE)),
                 PublicKeyFile.to_bytes(self.alice.public).decode())
        for secret in (self.alice.ed25519_private, self.alice.mldsa_seed):
            for text in files:
                self.assertNotIn(secret.hex(), text)
                self.assertNotIn(Codec.b64(secret), text)
            self.assertNotIn(secret.hex(), repr(self.alice))
            self.assertNotIn(str(list(secret)), repr(self.alice))
            self.assertNotIn(repr(secret), repr(self.alice))

    def test_the_fingerprint_covers_the_signing_keys(self):
        """Mallory must not be able to keep Alice's fingerprint on a public key
        file that carries Mallory's signing keys."""
        mallory = KeyPair.generate('Alice')
        forged = copy.deepcopy(PublicKeyFile.to_document(self.alice.public))
        forged['ed25519'] = Codec.b64(mallory.public.ed25519)
        forged['mldsa65'] = Codec.b64(mallory.public.mldsa65)
        self.assertNotEqual(PublicKeyFile.parse(forged).fingerprint, self.alice.fingerprint)
        for name in ('ed25519', 'mldsa65'):
            changed = copy.deepcopy(PublicKeyFile.to_document(self.alice.public))
            changed[name] = Codec.b64(getattr(mallory.public, name))
            self.assertNotEqual(PublicKeyFile.parse(changed).fingerprint, self.alice.fingerprint)
        # and it is not the fingerprint the same receiving keys would have without signing keys
        self.assertNotEqual(self.alice.fingerprint, PublicKey.fingerprint_of(self.alice.public.mlkem768,
                                                                             self.alice.public.x25519))

    def test_malformed_signing_keys_are_refused(self):
        public = self.alice.public
        for ed25519, mldsa65 in ((public.ed25519, b''), (b'', public.mldsa65), (public.ed25519[:-1], public.mldsa65),
                                 (public.ed25519, public.mldsa65 + b'\x00'), (b'x', b'y')):
            with self.assertRaisesRegex(CipherShareError, 'not a valid CipherShare public key'):
                PublicKey(public.mlkem768, public.x25519, 'Alice', ed25519=ed25519, mldsa65=mldsa65)
        with self.assertRaises(TypeError):          # the signing keys are given by name only
            PublicKey(public.mlkem768, public.x25519, 'Alice', '', public.ed25519, public.mldsa65)
        for ed25519, mldsa_seed in ((self.alice.ed25519_private, b''), (b'', self.alice.mldsa_seed),
                                    (b'\x01' * 31, self.alice.mldsa_seed)):
            with self.assertRaisesRegex(CipherShareError, 'Invalid private key material'):
                KeyPair.from_secrets('Alice', '', self.alice.mlkem_seed, self.alice.x25519_private,
                                     ed25519, mldsa_seed)

    def test_version_and_signing_keys_always_go_together(self):
        def broken(document, change, parse):
            document = copy.deepcopy(document)
            change(document)
            with self.assertRaises(CipherShareError):
                parse(as_file(document))

        new_public, old_public = (PublicKeyFile.to_document(key.public) for key in (self.alice, self.old))
        broken(new_public, lambda d: d.__setitem__('version', 1), PublicKeyFile.parse)
        broken(new_public, lambda d: d.pop('mldsa65'), PublicKeyFile.parse)
        broken(new_public, lambda d: d.pop('ed25519'), PublicKeyFile.parse)
        broken(new_public, lambda d: d.__setitem__('ed25519', ''), PublicKeyFile.parse)
        broken(new_public, lambda d: d.__setitem__('mldsa65', d['mldsa65'][:-4]), PublicKeyFile.parse)
        broken(new_public, lambda d: d.__setitem__('version', 2.0), PublicKeyFile.parse)
        broken(new_public, lambda d: d.__setitem__('version', True), PublicKeyFile.parse)
        broken(old_public, lambda d: d.__setitem__('version', 2), PublicKeyFile.parse)
        broken(old_public, lambda d: d.update(ed25519=new_public['ed25519'], mldsa65=new_public['mldsa65']),
               PublicKeyFile.parse)
        opening = lambda source: PrivateKeyFile.open(source, PASSPHRASE)   # noqa: E731
        new_private, old_private = (PrivateKeyFile.seal(key, PASSPHRASE) for key in (self.alice, self.old))
        broken(new_private, lambda d: d.__setitem__('version', 1), opening)
        broken(old_private, lambda d: d.__setitem__('version', 2), opening)
        broken(new_private, lambda d: d.__setitem__('sealed', old_private['sealed']), opening)
        # a sealed blob cannot be moved under another key's fingerprint
        broken(new_private, lambda d: d.__setitem__('fingerprint', KeyPair.generate('Eve').fingerprint), opening)

    def test_an_install_without_ml_dsa_still_encrypts_and_decrypts(self):
        """ML-KEM present, ML-DSA missing: nothing signs, and nothing crashes."""
        new_public = PublicKeyFile.to_bytes(self.alice.public)
        signed = EngineRegistry().get(Algorithm.PQ_X25519_MLKEM).encrypt(
            b'signed elsewhere', 'a.txt', Credentials(recipient=self.old.public, signer=self.alice))[0].to_bytes()
        with mock.patch.multiple(PostQuantumSupport, signing_available=False, mldsa=None, ed25519=None):
            plain = KeyPair.generate('No Signing Here')
            self.assertFalse(plain.can_sign)
            self.assertEqual(PublicKeyFile.to_document(plain.public)['version'], 1)
            with self.assertRaisesRegex(CipherShareError, 'before signing was added'):
                plain.sign(b'message')
            for attempt in (lambda: KeyPair.generate('Wants To Sign', signing=True),
                            lambda: PublicKeyFile.parse(new_public),
                            lambda: self.alice.sign(b'message')):
                with self.assertRaisesRegex(CipherShareError, 'ML-DSA'):
                    attempt()
            # a signed package still opens; its signature simply cannot be checked here
            package = Package.parse(signed)
            self.assertTrue(package.is_signed)
            recovered, _ = EngineRegistry().for_package(package).decrypt(package, Credentials(private_key=self.old))
            self.assertEqual(recovered, b'signed elsewhere')


@NEEDS_SIGNING
class SignedPackageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.registry = EngineRegistry()
        cls.alice = KeyPair.generate('Alice')        # the sender
        cls.bob = KeyPair.generate('Bob')            # the receiver
        cls.mallory = KeyPair.generate('Mallory')
        cls.payload = bytes(range(256)) * 4 + os.urandom(123)
        cls.from_alice = Credentials(recipient=cls.bob.public, signer=cls.alice)
        cls.checking = Credentials(private_key=cls.bob, sender=cls.alice.public)
        cls.unchecked = Credentials(private_key=cls.bob)

    def make(self, algorithm=Algorithm.PQ_X25519_MLKEM, data=None, name='report.pdf', credentials=None) -> Package:
        return self.registry.get(algorithm).encrypt(
            self.payload if data is None else data, name, credentials or self.from_alice)[0]

    def open(self, package, credentials=None):
        package = Package.parse(package)
        return self.registry.for_package(package).decrypt(package, credentials or self.checking)

    def assert_rejected(self, package, credentials=None, pattern='.'):
        with self.assertRaisesRegex(CipherShareError, pattern):
            self.open(package, credentials)

    def test_signed_round_trip(self):
        for algorithm in Algorithm.POST_QUANTUM:
            for data in (b'', self.payload, os.urandom(300000)):
                with self.subTest(algorithm=algorithm, size=len(data)):
                    package = self.make(algorithm, data)
                    self.assertEqual(package.version, 4)
                    self.assertTrue(package.is_signed)
                    self.assertEqual(package.sender_fingerprint, self.alice.fingerprint)
                    self.assertEqual(package.recipient_fingerprint, self.bob.fingerprint)
                    self.assertEqual(set(package.signature), {'ed25519', 'mldsa65'})
                    recovered, timings = self.open(package.to_bytes())
                    self.assertEqual(recovered, data)
                    self.assertIn('signature_ms', timings)
                    PackageSignature.verify(Package.parse(package.to_bytes()), self.alice.public)

    def test_an_unsigned_package_is_still_version_3(self):
        package = self.make(credentials=Credentials(recipient=self.bob.public))
        self.assertEqual(package.version, 3)
        self.assertFalse(package.is_signed)
        self.assertIsNone(package.sender_fingerprint)
        self.assertNotIn('signature', package.document)
        self.assertNotIn('sender_key', package.header)
        recovered, timings = self.open(package, self.checking)
        self.assertEqual(recovered, self.payload)
        self.assertNotIn('signature_ms', timings)
        with self.assertRaisesRegex(CipherShareError, 'not signed'):
            PackageSignature.verify(package, self.alice.public)

    def test_any_change_is_rejected_by_a_receiver_who_knows_the_sender(self):
        for algorithm in Algorithm.POST_QUANTUM:
            original = self.make(algorithm)
            signature = lambda d: d['signature']   # noqa: E731
            changes = {
                'ed25519 signature': lambda d: signature(d).__setitem__('ed25519', flip(signature(d)['ed25519'])),
                'mldsa signature first byte': lambda d: signature(d).__setitem__('mldsa65', flip(signature(d)['mldsa65'])),
                'mldsa signature last byte': lambda d: signature(d).__setitem__('mldsa65', flip(signature(d)['mldsa65'], -1)),
                'ciphertext': lambda d: d.__setitem__('ciphertext', flip(d['ciphertext'], 9)),
                'tag': lambda d: d.__setitem__('tag', flip(d['tag'])),
                'nonce': lambda d: d.__setitem__('nonce', flip(d['nonce'])),
                'name': lambda d: d['header'].__setitem__('original_name', 'other.pdf'),
                'created': lambda d: d['header'].__setitem__('created_utc', '2001-01-01T00:00:00+00:00'),
                'recipient': lambda d: d['header'].__setitem__('recipient_key', self.mallory.fingerprint),
                'sender': lambda d: d['header'].__setitem__('sender_key', self.mallory.fingerprint),
                'key block': lambda d: d['header']['kem'].__setitem__('mlkem_ct', flip(d['header']['kem']['mlkem_ct'], 40)),
            }
            for label, change in changes.items():
                with self.subTest(algorithm=algorithm, changed=label):
                    document = copy.deepcopy(original.document)
                    change(document)
                    self.assert_rejected(document)
                    self.assert_rejected(as_file(document))
            self.assertEqual(self.open(original)[0], self.payload)

    def test_a_changed_signature_is_named_as_the_problem(self):
        document = copy.deepcopy(self.make().document)
        document['signature']['mldsa65'] = flip(document['signature']['mldsa65'], 100)
        self.assert_rejected(document, pattern='signature on this package does not match')
        with self.assertRaisesRegex(CipherShareError, 'signature on this package does not match'):
            self.registry.for_package(Package.parse(document)).verify(document, self.checking)
        # Without the sender's public key nothing can be checked: the package opens,
        # and it is the caller's job to say that the signature was not checked.
        self.assertEqual(self.open(document, self.unchecked)[0], self.payload)

    def test_the_wrong_public_key_is_not_accepted_as_the_sender(self):
        package = self.make()
        self.assert_rejected(package, Credentials(private_key=self.bob, sender=self.mallory.public),
                             'not the public key this package names')
        self.assert_rejected(package, Credentials(private_key=self.bob, sender='alice.cspub'),
                             'not the public key this package names')
        # a key pair may stand in for its public key
        self.assertEqual(self.open(package, Credentials(private_key=self.bob, sender=self.alice))[0], self.payload)

    def test_the_signature_cannot_be_stripped(self):
        """Without the file key nobody can turn a signed package into an unsigned one."""
        for with_sender in (self.checking, self.unchecked):
            stripped = copy.deepcopy(self.make().document)
            del stripped['signature']
            with self.assertRaises(CipherShareError):
                Package.parse(stripped)                          # still says it is signed
            stripped['header']['version'] = 3
            with self.assertRaises(CipherShareError):
                Package.parse(stripped)                          # still names a sender
            del stripped['header']['sender_key']
            Package.parse(stripped)                              # well formed now, but ...
            self.assert_rejected(stripped, with_sender, 'authentication failed')

    def test_the_signature_cannot_be_replaced_by_somebody_elses(self):
        """Mallory intercepts Alice's package and signs it as her own."""
        taken = copy.deepcopy(self.make().document)
        taken['header']['sender_key'] = self.mallory.fingerprint
        del taken['signature']
        taken['signature'] = PackageSignature.sign(Package(taken), self.mallory)
        resigned = Package.parse(as_file(taken))
        PackageSignature.verify(resigned, self.mallory.public)   # her signature itself is genuine
        self.assert_rejected(resigned, Credentials(private_key=self.bob, sender=self.mallory.public),
                             'authentication failed')            # but the file key never covered her name
        self.assert_rejected(resigned, self.unchecked, 'authentication failed')

    def test_a_signature_cannot_be_moved_to_another_package(self):
        first, second = self.make(data=b'pay 10'), self.make(data=b'pay 99')
        moved = copy.deepcopy(second.document)
        moved['signature'] = first.document['signature']
        self.assert_rejected(moved, pattern='signature on this package does not match')
        for name in ('ed25519', 'mldsa65'):                      # one genuine signature out of two
            half = copy.deepcopy(second.document)
            half['signature'][name] = first.document['signature'][name]
            self.assert_rejected(half, pattern='signature on this package does not match')

    def test_signing_needs_an_unlocked_key_pair_that_can_sign(self):
        old = KeyPair.generate('Old Key', signing=False)
        with self.assertRaisesRegex(CipherShareError, 'before signing was added'):
            self.make(credentials=Credentials(recipient=self.bob.public, signer=old))
        for signer in (self.alice.public, 'alice.cskey', b'bytes'):
            with self.assertRaisesRegex(CipherShareError, 'Unlock the key pair'):
                self.make(credentials=Credentials(recipient=self.bob.public, signer=signer))
        # an older key pair still receives signed files, and a new one unsigned files
        package = self.make(credentials=Credentials(recipient=old.public, signer=self.alice))
        self.assertEqual(self.open(package, Credentials(private_key=old, sender=self.alice.public))[0], self.payload)

    def test_sender_and_receiver_may_be_the_same_key_pair(self):
        package = self.make(credentials=Credentials(recipient=self.alice.public, signer=self.alice))
        self.assertEqual(self.open(package, Credentials(private_key=self.alice, sender=self.alice.public))[0],
                         self.payload)

    def test_malformed_signed_packages(self):
        good = self.make()
        Package.parse(good.to_bytes())

        def broken(change, document=None):
            document = copy.deepcopy(document or good.document)
            change(document)
            with self.assertRaises(CipherShareError):
                Package.parse(as_file(document))

        signature = lambda d: d['signature']   # noqa: E731
        broken(lambda d: d.pop('signature'))
        broken(lambda d: d.__setitem__('signature', 'text'))
        broken(lambda d: d.__setitem__('signature', {}))
        broken(lambda d: signature(d).pop('ed25519'))
        broken(lambda d: signature(d).pop('mldsa65'))
        broken(lambda d: signature(d).__setitem__('extra', 'AAAA'))
        broken(lambda d: signature(d).__setitem__('ed25519', signature(d)['ed25519'][:-4]))
        broken(lambda d: signature(d).__setitem__('mldsa65', signature(d)['mldsa65'][:-4]))
        broken(lambda d: signature(d).__setitem__('mldsa65', 'not base64!'))
        broken(lambda d: signature(d).__setitem__('ed25519', 5))
        broken(lambda d: d['header'].pop('sender_key'))
        broken(lambda d: d['header'].__setitem__('sender_key', 'AB' * 32))     # must be lower-case hex
        broken(lambda d: d['header'].__setitem__('sender_key', 'ab' * 31))
        broken(lambda d: d['header'].__setitem__('version', 3))
        broken(lambda d: d['header'].__setitem__('version', 5))
        broken(lambda d: d['header'].__setitem__('algorithm', Algorithm.AES))
        # no other kind of package may carry a signature or name a sender
        unsigned = self.make(credentials=Credentials(recipient=self.bob.public)).document
        broken(lambda d: d.__setitem__('signature', good.document['signature']), unsigned)
        broken(lambda d: d['header'].__setitem__('sender_key', self.alice.fingerprint), unsigned)
        broken(lambda d: d['header'].__setitem__('version', 4), unsigned)
        shared = self.registry.get(Algorithm.AES).encrypt(
            b'hello', 'a.txt', Credentials(aes_key=AesKey.generate()))[0].document
        broken(lambda d: d.__setitem__('signature', good.document['signature']), shared)
        broken(lambda d: d['header'].__setitem__('sender_key', self.alice.fingerprint), shared)
        broken(lambda d: d['header'].__setitem__('version', 4), shared)

    def test_long_unicode_filename_still_fits_the_header(self):
        name = '\U0001F512' * 116 + '.bin'
        package = self.make(data=b'data', name=name)
        self.assertEqual(package.original_name, name)
        self.assertEqual(self.open(package.to_bytes())[0], b'data')

    def test_private_signing_material_is_not_in_the_package(self):
        package = self.make().to_bytes()
        for secret in (self.alice.ed25519_private, self.alice.mldsa_seed):
            self.assertNotIn(secret.hex().encode(), package)
            self.assertNotIn(Codec.b64(secret).encode(), package)

    def test_tamper_helper_knows_the_signature(self):
        tamper = TamperTest(self.registry)
        signed = self.make()
        unsigned = self.make(credentials=Credentials(recipient=self.bob.public))
        shared = self.registry.get(Algorithm.AES).encrypt(b'hi', 'a.txt', Credentials(aes_key=AesKey.generate()))[0]
        self.assertEqual(tamper.fields_for(signed), ('ciphertext', 'tag', 'header', 'kem', 'signature'))
        self.assertEqual(tamper.fields_for(unsigned), ('ciphertext', 'tag', 'header', 'kem'))
        self.assertEqual(tamper.fields_for(shared), ('ciphertext', 'tag', 'header'))
        for field in tamper.fields_for(signed):
            with self.subTest(field=field):
                result = tamper.run(signed, field, self.checking)
                self.assertTrue(result['rejected'])
                self.assertNotEqual(result['tampered'].document, signed.document)
        self.assertEqual(self.open(signed)[0], self.payload)         # only the copy was changed
        with self.assertRaisesRegex(CipherShareError, 'Only signed packages'):
            tamper.tampered_copy(unsigned, 'signature')


@NEEDS_SIGNING
class SigningApiTests(ServerTestCase):
    """The same, through the calls the pages make."""

    @staticmethod
    def b64(data: bytes) -> str:
        return base64.b64encode(data).decode('ascii')

    def encrypt(self, recipient, **more):
        return self.call('encrypt', algorithm=Algorithm.PQ_X25519_MLKEM, name='plan.pdf',
                         data=self.b64(b'%PDF-1.4 the plan'), recipient=recipient, **more)

    def last_record(self) -> dict:
        return self.call('records')['records'][-1]

    def test_sign_inspect_and_decrypt_with_stored_keys(self):
        self.assertEqual(self.call('state')['signing'], {'available': True})
        me = self.call('keys/create', owner='Abdul', passphrase=PASSPHRASE)['key']
        self.assertTrue(me['signing'])
        made = self.encrypt(me['fingerprint'], signer=me['fingerprint'], passphrase=PASSPHRASE)
        self.assertEqual(made['summary']['signer']['owner'], 'Abdul')
        self.assertIn('signed by Abdul', self.last_record()['details'])
        self.assertTrue(Package.parse(made['package']).is_signed)
        seen = self.call('inspect', package=made['package'])['signature']
        self.assertEqual((seen['state'], seen['signer']['own'], seen['signer']['owner']), ('valid', True, 'Abdul'))
        opened = self.call('decrypt', package=made['package'], passphrase=PASSPHRASE)
        self.assertEqual(base64.b64decode(opened['data']), b'%PDF-1.4 the plan')
        self.assertEqual(opened['signature']['state'], 'valid')
        self.assertEqual(opened['key_kind'], 'key_pair')
        self.assertIn('signed by Abdul', self.last_record()['details'])
        # an unsigned package says so
        plain = self.encrypt(me['fingerprint'])
        self.assertIsNone(plain['summary']['signer'])
        self.assertIsNone(self.call('inspect', package=plain['package'])['signature'])
        self.assertIsNone(self.call('decrypt', package=plain['package'], passphrase=PASSPHRASE)['signature'])
        self.assertIn('not signed', self.last_record()['details'])
        # the integrity laboratory can change the signature of a signed package only
        result = self.call('integrity', package=made['package'], field='signature', passphrase=PASSPHRASE)
        self.assertTrue(result['rejected'])
        self.assertEqual(self.call('inspect', package=result['tampered'])['signature']['state'], 'invalid')
        self.refused('decrypt', 'signature on this package does not match', package=result['tampered'],
                     passphrase=PASSPHRASE)
        self.refused('integrity', 'not signed', package=plain['package'], field='signature', passphrase=PASSPHRASE)

    def test_signing_requests_are_checked(self):
        me = self.call('keys/create', owner='Signer', passphrase=PASSPHRASE)['key']
        stranger = KeyPair.generate('Stranger')
        self.call('keys/import', text=PublicKeyFile.to_bytes(stranger.public).decode())
        self.refused('encrypt', 'Wrong passphrase', algorithm=Algorithm.PQ_MLKEM, name='a.bin', data=self.b64(b'x'),
                     recipient=me['fingerprint'], signer=me['fingerprint'], passphrase='not this one')
        self.refused('encrypt', 'Enter the passphrase', algorithm=Algorithm.PQ_MLKEM, name='a.bin',
                     data=self.b64(b'x'), recipient=me['fingerprint'], signer=me['fingerprint'])
        # only one's own key pairs can sign: not a contact's key, not an unknown one
        for signer in (stranger.fingerprint, 'ab' * 32):
            self.refused('encrypt', 'chosen for signing is not on this computer', algorithm=Algorithm.PQ_MLKEM,
                         name='a.bin', data=self.b64(b'x'), recipient=me['fingerprint'], signer=signer,
                         passphrase=PASSPHRASE)
        self.refused('encrypt', 'Invalid key fingerprint', algorithm=Algorithm.PQ_MLKEM, name='a.bin',
                     data=self.b64(b'x'), recipient=me['fingerprint'], signer='../../etc', passphrase=PASSPHRASE)
        self.refused('encrypt', 'Only a file locked to a key pair', algorithm=Algorithm.AES, name='a.txt',
                     data=self.b64(b'x'), aes_key=self.call('secrets/new')['aes_key'], signer=me['fingerprint'],
                     passphrase=PASSPHRASE)
        # a key pair from before signing is refused at once, with the reason
        old = KeyPair.generate('Old Key', signing=False)
        added = self.call('keys/import', text=PrivateKeyFile.to_bytes(old, PASSPHRASE).decode(),
                          passphrase=PASSPHRASE)
        self.assertFalse(added['key']['signing'])
        self.refused('encrypt', 'before signing was added', algorithm=Algorithm.PQ_MLKEM, name='a.bin',
                     data=self.b64(b'x'), recipient=me['fingerprint'], signer=old.fingerprint, passphrase=PASSPHRASE)

    def test_a_signature_is_only_trusted_as_far_as_the_signers_key_is_known(self):
        me = self.call('keys/create', owner='Receiver', passphrase=PASSPHRASE)['key']
        mine = PublicKeyFile.parse(self.call('keys/export', fingerprint=me['fingerprint'])['text'])
        sender = KeyPair.generate('Sara')
        package = EngineRegistry().get(Algorithm.PQ_X25519_MLKEM).encrypt(
            b'from Sara', 'note.txt', Credentials(recipient=mine, signer=sender))[0].to_bytes().decode()
        # her public key is not here: the package opens, but nothing is claimed about the sender
        seen = self.call('inspect', package=package)['signature']
        self.assertEqual((seen['state'], seen['signer']['known'], seen['signer']['owner']), ('unknown', False, ''))
        self.assertEqual(seen['signer']['fingerprint'], sender.fingerprint)
        opened = self.call('decrypt', package=package, passphrase=PASSPHRASE)
        self.assertEqual(base64.b64decode(opened['data']), b'from Sara')
        self.assertEqual(opened['signature']['state'], 'unknown')
        self.assertIn('signature not checked', self.last_record()['details'])
        self.refused('integrity', 'not on this computer', package=package, field='signature', passphrase=PASSPHRASE)
        # with her public key the signature is checked; her name counts once the key is verified
        self.call('keys/import', text=PublicKeyFile.to_bytes(sender.public).decode())
        seen = self.call('decrypt', package=package, passphrase=PASSPHRASE)['signature']
        self.assertEqual((seen['state'], seen['signer']['owner'], seen['signer']['verified']), ('valid', 'Sara', False))
        self.call('keys/verify', fingerprint=sender.fingerprint, verified=True)
        self.assertTrue(self.call('inspect', package=package)['signature']['signer']['verified'])
        # a package that only claims to come from her is refused
        forged = json.loads(package)
        forged['signature']['ed25519'] = flip(forged['signature']['ed25519'])
        forged = json.dumps(forged)
        self.assertEqual(self.call('inspect', package=forged)['signature']['state'], 'invalid')
        self.refused('decrypt', 'signature on this package does not match', package=forged, passphrase=PASSPHRASE)
        self.assertEqual(self.last_record()['outcome'], 'rejected')
        # a wrong passphrase is still the first thing reported
        self.refused('decrypt', 'Wrong passphrase', package=package, passphrase='not this one')


if __name__ == '__main__':
    unittest.main()
