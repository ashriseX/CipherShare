"""Encrypting, inspecting and decrypting files."""
import base64

from ...algorithm import Algorithm
from ...ciphers.classical_settings import ClassicalSettings
from ...engines.credentials import Credentials
from ...errors import CipherShareError
from ...filename import FileName
from ...keys.key_pair import KeyPair
from ...packages.package import Package
from .controller import Controller


class FileController(Controller):
    PREVIEW_CHARS = 1500

    def routes(self):
        return {'encrypt': self.encrypt, 'inspect': self.inspect, 'decrypt': self.decrypt}

    def encrypt(self, inputs):
        services = self.services
        engine = services.registry.get(inputs.text('algorithm', limit=64))
        name = FileName.safe(inputs.text('name', 'message.txt', limit=400), 'message.txt')
        data = inputs.file_bytes()
        recipient = signer = None
        if engine.key_kind != 'key_pair' and inputs.has('signer'):
            raise CipherShareError('Only a file locked to a key pair can be signed.')
        if engine.key_kind == 'key_pair':
            recipient = services.key_store.find_public(inputs.fingerprint('recipient'))
            if recipient is None:
                raise CipherShareError('The chosen recipient key is no longer on this computer.')
            if inputs.has('signer'):
                signer = self._signer(inputs)
            credentials = Credentials(recipient=recipient, signer=signer)
        elif engine.key_kind == 'aes':
            credentials = Credentials(aes_key=inputs.text('aes_key', ''))
        else:
            credentials = Credentials(hmac_key=inputs.text('hmac_key', ''),
                                      settings=self.settings_from(inputs) or ClassicalSettings())
        package, metrics = engine.encrypt(data, name, credentials)
        package_bytes = package.to_bytes()
        services.log.add('encrypt', engine.algorithm, len(data), metrics,
                         details=f'package {len(package_bytes)} bytes'
                                 + (f', signed by {signer.owner}' if signer else ''))
        return {
            'package': package_bytes.decode('utf-8'),
            # ".txt" on the end lets chat apps that only accept known file types carry it.
            'file_name': name + Package.EXTENSION + '.txt',
            'summary': {'algorithm': engine.algorithm, 'label': engine.label, 'secure': engine.secure,
                        'original_name': package.original_name, 'original_bytes': len(data),
                        'package_bytes': len(package_bytes),
                        'ciphertext_sha256': package.ciphertext_sha256(), 'metrics': metrics,
                        'recipient': (self.describe_fingerprint(recipient.fingerprint)
                                      if recipient else None),
                        'signer': (self.describe_fingerprint(signer.fingerprint)
                                   if signer else None)},
        }

    def _signer(self, inputs) -> KeyPair:
        """The user's own key pair to sign with, unlocked with its passphrase
        and forgotten again once the request is answered."""
        store = self.services.key_store
        fingerprint = inputs.fingerprint('signer')
        public = store.find_public(fingerprint)
        if public is None or not store.is_own(fingerprint):
            raise CipherShareError('The key pair chosen for signing is not on this computer.')
        if not public.has_signing_keys:
            raise CipherShareError(KeyPair.CANNOT_SIGN)   # before the slow unlock
        return store.unlock(fingerprint, inputs.text('passphrase', '', limit=1024))

    def _describe_package(self, package: Package) -> dict:
        engine = self.services.registry.for_package(package)
        return {'algorithm': package.algorithm, 'label': engine.label, 'key_kind': engine.key_kind,
                'secure': engine.secure, 'available': engine.available, 'version': package.version,
                'original_name': package.original_name, 'original_bytes': package.original_bytes,
                'created_utc': str(package.header.get('created_utc', ''))[:40],
                # Version-1 classical packages do not carry the cipher settings.
                'needs_settings': package.algorithm in Algorithm.CLASSICAL and package.version == 1,
                'recipient': (self.describe_fingerprint(package.recipient_fingerprint)
                              if package.is_post_quantum else None),
                'signature': self.describe_signature(package)}

    def inspect(self, inputs):
        """What a package says about itself. Nothing here is authenticated yet,
        except a signature, which is checked whenever the signer's public key is
        on this computer."""
        return self._describe_package(Package.parse(inputs.package_text()))

    @staticmethod
    def _decrypt_note(package: Package, signature) -> str:
        """The line the activity log keeps about an opened package."""
        if signature and signature['state'] == 'valid':
            return f'authentic; signed by {signature["signer"]["owner"]}'
        if signature:
            return 'authentic; signature not checked, the signer\'s key is not here'
        if package.is_post_quantum:
            return 'authentic; not signed'
        return 'authentic'

    def decrypt(self, inputs):
        services = self.services
        package = Package.parse(inputs.package_text())
        engine = services.registry.for_package(package)
        try:
            data, metrics = engine.decrypt(package, self.opening_credentials(inputs, package))
        except CipherShareError as ex:
            services.log.add('decrypt', package.algorithm, package.original_bytes, outcome='rejected',
                             details=str(ex).splitlines()[0][:160])
            raise
        signature = self.describe_signature(package)
        services.log.add('decrypt', package.algorithm, len(data), metrics,
                         details=self._decrypt_note(package, signature))
        name = FileName.safe(package.original_name)
        # The content could not be looked at while it was encrypted, so it is checked now,
        # before the page offers to save it.
        inspection = services.inspector.inspect(name, data)
        result = {'name': name, 'bytes': len(data),
                  'data': base64.b64encode(data).decode('ascii'), 'metrics': metrics,
                  'algorithm': package.algorithm, 'label': engine.label, 'preview': None,
                  'key_kind': engine.key_kind, 'signature': signature,
                  'inspection': inspection.to_dict()}
        if package.header['encoding'] == 'utf-8':
            text = data.decode('utf-8')
            result['preview'] = text[:self.PREVIEW_CHARS]
            result['preview_cut'] = len(text) > self.PREVIEW_CHARS
        return result
