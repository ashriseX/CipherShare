"""Key pairs and contacts."""
from ...errors import CipherShareError
from ...filename import FileName
from ...keys.aes_key import AesKey
from ...keys.hmac_key import HmacKey
from ...keys.key_document import KeyDocument
from ...keys.key_pair import KeyPair
from ...keys.private_key_file import PrivateKeyFile
from ...keys.public_key_file import PublicKeyFile
from ...ciphers.classical_settings import ClassicalSettings
from ...limits import Limits
from .controller import Controller


class KeyController(Controller):
    def routes(self):
        return {'keys/list': self.list, 'keys/create': self.create, 'keys/import': self.import_file,
                'keys/verify': self.verify, 'keys/remove': self.remove, 'keys/export': self.export,
                'secrets/new': self.new_secrets}

    def list(self, inputs=None):
        """The user's key pairs and their contacts. A key that is both (a contact
        whose key pair was later added here) is listed once, as the user's own."""
        store = self.services.key_store
        own = store.key_pairs()
        mine = {public.fingerprint for public in own}
        contacts = []
        for contact in store.contacts():
            if contact.public.fingerprint not in mine:
                contacts.append(self.describe_key(contact.public, False, contact.verified))
        return {'own': [self.describe_key(public, True, True) for public in own],
                'contacts': contacts}

    def _list_with(self, extra: dict) -> dict:
        """The key list plus a few more entries, for answers that show a change."""
        answer = self.list()
        answer.update(extra)
        return answer

    def create(self, inputs):
        owner = inputs.text('owner', limit=200)
        passphrase = inputs.text('passphrase', limit=1024)
        public = self.services.key_store.add_key_pair(KeyPair.generate(owner), passphrase)
        self.services.log.add('create key pair', 'ML-KEM-768 + X25519', 0,
                              details=f'fingerprint {public.fingerprint[:16]}'
                                      + (', with signing keys' if public.has_signing_keys else ''))
        return self._list_with({'key': self.describe_key(public, True, True)})

    def import_file(self, inputs):
        """Add a key file: a public key becomes a contact, a private key file one
        of the user's own key pairs (after its passphrase has opened it)."""
        text = inputs.text('text', limit=Limits.MAX_KEY_FILE_BYTES)
        store = self.services.key_store
        if f'"{KeyDocument.PRIVATE_MAGIC}"' in text:
            summary = PrivateKeyFile.describe(text)
            if not inputs.has('passphrase'):
                return {'needs_passphrase': True, 'owner': summary['owner'],
                        'short': summary['fingerprint'][:16].upper()}
            public = store.import_key_pair(text, inputs.text('passphrase', limit=1024))
            return self._list_with({'kind': 'key_pair', 'key': self.describe_key(public, True, True)})
        public = PublicKeyFile.parse(text)
        if store.is_own(public.fingerprint):
            raise CipherShareError('This is the public half of one of your own key pairs; it is already here.')
        contact = store.add_contact(public)
        return self._list_with({'kind': 'contact',
                                'key': self.describe_key(contact.public, False, contact.verified)})

    def verify(self, inputs):
        self.services.key_store.set_verified(inputs.fingerprint(), inputs.boolean('verified'))
        return self.list()

    def remove(self, inputs):
        store = self.services.key_store
        fingerprint = inputs.fingerprint()
        if inputs.choice('kind', ('contact', 'key_pair')) == 'contact':
            store.remove_contact(fingerprint)
        else:
            # Deleting a key pair is final, so the page must send back the owner's name.
            public = store.find_public(fingerprint)
            if public is None or not store.is_own(fingerprint):
                raise CipherShareError('No private key for this fingerprint is stored on this computer.')
            if inputs.text('confirm_owner', '', limit=200).strip() != public.owner:
                raise CipherShareError('Type the key owner\'s name exactly to delete this key pair.')
            store.remove_key_pair(fingerprint)
            self.services.log.add('delete key pair', 'ML-KEM-768 + X25519', 0,
                                  details=f'fingerprint {fingerprint[:16]}')
        return self.list()

    def export(self, inputs):
        """A key file to save or share. The private part leaves only in its
        passphrase-sealed form, exactly as it is stored."""
        store = self.services.key_store
        fingerprint = inputs.fingerprint()
        public = store.find_public(fingerprint)
        if public is None:
            raise CipherShareError('Unknown key.')
        stem = FileName.safe(public.owner.replace(' ', '_'), 'key') + '_' + fingerprint[:8]
        if inputs.choice('part', ('public', 'private'), 'public') == 'private':
            return {'name': stem + PrivateKeyFile.EXTENSION,
                    'text': store.private_document(fingerprint).decode('utf-8')}
        return {'name': stem + PublicKeyFile.EXTENSION,
                'text': PublicKeyFile.to_bytes(public).decode('utf-8')}

    def new_secrets(self, inputs):
        """Fresh random shared keys and cipher settings for the page to fill in."""
        settings = ClassicalSettings.random()
        return {'hmac_key': HmacKey.generate(), 'aes_key': AesKey.generate(),
                'settings': {'shift': settings.shift, 'vigenere': settings.vigenere,
                             'transposition': settings.transposition}}
