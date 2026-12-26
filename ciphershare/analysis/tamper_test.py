"""Demonstrates that an altered package is rejected."""
import copy

from ..codec import Codec
from ..engines.credentials import Credentials
from ..engines.engine_registry import EngineRegistry
from ..errors import CipherShareError
from ..packages.package import Package


class TamperTest:
    """Changes one protected part of a COPY of a package and checks that the
    engine refuses it, while the untouched original still verifies."""

    FIELDS = ('ciphertext', 'tag', 'header', 'kem', 'signature')

    def __init__(self, registry: EngineRegistry = None):
        self.registry = registry or EngineRegistry()

    @classmethod
    def fields_for(cls, package) -> tuple:
        """The parts this package has: every package has the first three, a
        post-quantum one a key block, a signed one a signature."""
        package = Package.parse(package)
        fields = ['ciphertext', 'tag', 'header']
        if package.is_post_quantum:
            fields.append('kem')
        if package.is_signed:
            fields.append('signature')
        return tuple(fields)

    @staticmethod
    def _flip_first_bit(value: str) -> str:
        data = bytearray(Codec.unb64(value))
        if data:
            data[0] ^= 0x01
        else:
            data = bytearray(b'X')
        return Codec.b64(bytes(data))

    def tampered_copy(self, package, field: str = 'ciphertext') -> Package:
        """A deliberately damaged copy; the original is left untouched."""
        clone = copy.deepcopy(Package.parse(package).document)
        if field == 'header':
            clone['header']['original_name'] = 'tampered_' + clone['header']['original_name'][:100]
        elif field == 'kem':
            # One flipped bit in the ML-KEM ciphertext: decapsulation then yields an
            # unrelated secret, so the file key can no longer be unlocked.
            if 'kem' not in clone['header']:
                raise CipherShareError('Only post-quantum packages have a key-encapsulation block to alter.')
            clone['header']['kem']['mlkem_ct'] = self._flip_first_bit(clone['header']['kem']['mlkem_ct'])
        elif field == 'signature':
            # One flipped bit in the ML-DSA signature: it no longer matches the package.
            # It is only noticed by a receiver who has the sender's public key.
            if 'signature' not in clone:
                raise CipherShareError('Only signed packages have a signature to alter.')
            clone['signature']['mldsa65'] = self._flip_first_bit(clone['signature']['mldsa65'])
        elif field in ('ciphertext', 'tag'):
            clone[field] = self._flip_first_bit(clone[field])
        else:
            raise CipherShareError('Unknown tampering test.')
        return Package(clone)

    def run(self, package, field: str, credentials: Credentials) -> dict:
        package = Package.parse(package)
        engine = self.registry.for_package(package)
        authentic_ms = engine.verify(package, credentials)     # the genuine package must pass
        tampered = self.tampered_copy(package, field)
        try:
            engine.verify(tampered, credentials)
            rejected = False
        except CipherShareError:
            rejected = True
        return {'algorithm': package.algorithm, 'field': field, 'authentic_ms': authentic_ms,
                'rejected': rejected, 'tampered': tampered}
