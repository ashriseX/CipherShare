"""Base class of the API controllers."""
from abc import ABC, abstractmethod

from ...algorithm import Algorithm
from ...ciphers.classical_settings import ClassicalSettings
from ...engines.credentials import Credentials
from ...engines.package_signature import PackageSignature
from ...errors import CipherShareError
from ...keys.public_key import PublicKey
from ...packages.package import Package
from ..inputs import Inputs
from ..services import Services


class Controller(ABC):
    """A group of related API calls. Each call takes the request's Inputs and
    returns a dictionary that is sent back as JSON."""

    def __init__(self, services: Services):
        self.services = services

    @abstractmethod
    def routes(self) -> dict:
        """Route name -> method."""

    # ------------------------------------------------------------ shared helpers
    def describe_key(self, public: PublicKey, own: bool, verified: bool) -> dict:
        return {'fingerprint': public.fingerprint,
                'fingerprint_text': public.formatted_fingerprint('\n'),
                'short': PublicKey.format_fingerprint(public.fingerprint, ' ')[:19],
                'owner': public.owner, 'created_utc': public.created_utc,
                'own': own, 'verified': verified, 'signing': public.has_signing_keys}

    def describe_fingerprint(self, fingerprint):
        """What this computer knows about the key with a fingerprint."""
        store = self.services.key_store
        public = store.find_public(fingerprint)
        if public is None:
            return {'fingerprint': fingerprint, 'known': False, 'own': False, 'verified': False,
                    'owner': '', 'fingerprint_text': PublicKey.format_fingerprint(fingerprint, '\n'),
                    'short': PublicKey.format_fingerprint(fingerprint, ' ')[:19]}
        answer = self.describe_key(public, store.is_own(fingerprint), store.is_verified(fingerprint))
        answer['known'] = True
        return answer

    def describe_signature(self, package: Package):
        """Who a package says signed it, and what this computer can tell about
        that. None for a package that is not signed.

            valid     the signer's public key is here and the signature matches
            invalid   the signer's public key is here and the signature does not match
            unknown   the signer's public key is not here, so nothing was checked
        """
        if not package.is_signed:
            return None
        signer = self.describe_fingerprint(package.sender_fingerprint)
        state = 'unknown'
        if signer['known']:
            try:
                PackageSignature.verify(package, self.services.key_store.find_public(signer['fingerprint']))
                state = 'valid'
            except CipherShareError:
                state = 'invalid'
        return {'state': state, 'signer': signer}

    @staticmethod
    def settings_from(inputs: Inputs):
        settings = inputs.mapping('settings')
        if settings is None:
            return None
        return ClassicalSettings(shift=settings.raw('shift', 3),
                                 vigenere=settings.text('vigenere', 'SECURE', limit=128),
                                 transposition=settings.text('transposition', 'CIPHER', limit=128))

    def opening_credentials(self, inputs: Inputs, package: Package) -> Credentials:
        """Credentials for opening or checking a package. A post-quantum package
        names its key pair, which is unlocked here with the passphrase and
        forgotten again once the request is answered."""
        if package.is_post_quantum:
            store = self.services.key_store
            if not store.is_own(package.recipient_fingerprint):
                raise CipherShareError(
                    'This file is locked to a key pair that is not on this computer.\n'
                    f'Its fingerprint starts with {package.recipient_fingerprint[:16].upper()}. '
                    'If you have that key file, add it on the Keys page.')
            key_pair = store.unlock(package.recipient_fingerprint, inputs.text('passphrase', '', limit=1024))
            # With the sender's public key the engine checks the signature and refuses a
            # bad one. Without it the package still opens, and is reported as unchecked.
            sender = store.find_public(package.sender_fingerprint) if package.is_signed else None
            return Credentials(private_key=key_pair, sender=sender)
        if package.algorithm == Algorithm.AES:
            return Credentials(aes_key=inputs.text('aes_key', ''))
        return Credentials(hmac_key=inputs.text('hmac_key', ''), settings=self.settings_from(inputs))

    def describe_engine(self, engine) -> dict:
        return {'algorithm': engine.algorithm, 'label': engine.label, 'summary': engine.summary,
                'any_file_type': engine.any_file_type, 'key_kind': engine.key_kind,
                'secure': engine.secure, 'available': engine.available}
