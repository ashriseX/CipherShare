"""The sender's signature on a post-quantum package."""
import hashlib

from ..codec import Codec
from ..errors import CipherShareError
from ..keys.key_pair import KeyPair
from ..keys.public_key import PublicKey
from ..packages.package import Package


class PackageSignature:
    """Shows who made a package.

    A package locked to a public key proves it was not altered, but anyone who
    holds that public key could have made it. A signed package also carries two
    signatures made with the sender's private signing keys, Ed25519 and
    ML-DSA-65 (FIPS 204). Both must verify, so a forger has to break both.

    The signatures cover the whole package: the header (which names the sender
    and the receiver and holds the locked file key), the nonce, the tag and the
    ciphertext. A signature therefore cannot be moved to another package, and a
    signed package cannot be re-addressed to somebody else.

    The header names the sender, and the header is also authenticated with the
    file key. So nobody who cannot open the package can strip the signature or
    put their own in its place: either change breaks the package.
    """

    LABEL = b'CipherShare-package-signature-v1'

    @classmethod
    def message(cls, package: Package) -> bytes:
        """The bytes that are signed: a label, the SHA-256 of the header and
        the SHA-256 of the encrypted content. Both digests have a fixed length,
        and so have the nonce and the tag, so the parts cannot be read two ways."""
        header_digest = hashlib.sha256(package.header_bytes()).digest()
        content_digest = hashlib.sha256(package.nonce + package.tag + package.ciphertext).digest()
        return cls.LABEL + b'\x00' + header_digest + content_digest

    @classmethod
    def sign(cls, package: Package, signer: KeyPair) -> dict:
        """The signature block for a finished package whose header names ``signer``."""
        if not isinstance(signer, KeyPair):
            raise CipherShareError('Unlock the key pair you want to sign with first.')
        if package.sender_fingerprint != signer.fingerprint:
            raise CipherShareError('The package does not name this key pair as its sender.')
        ed25519_signature, mldsa_signature = signer.sign(cls.message(package))
        return {'ed25519': Codec.b64(ed25519_signature), 'mldsa65': Codec.b64(mldsa_signature)}

    @classmethod
    def verify(cls, package: Package, sender: PublicKey) -> None:
        """Raise CipherShareError unless ``sender`` is the key the package names
        and both of its signatures are genuine."""
        if not package.is_signed:
            raise CipherShareError('This package is not signed.')
        if isinstance(sender, KeyPair):
            sender = sender.public
        if not isinstance(sender, PublicKey) or sender.fingerprint != package.sender_fingerprint:
            raise CipherShareError('That is not the public key this package names as its sender.')
        ed25519_signature = Codec.unb64(package.signature['ed25519'])
        mldsa_signature = Codec.unb64(package.signature['mldsa65'])
        if not sender.verifies(cls.message(package), ed25519_signature, mldsa_signature):
            raise CipherShareError(
                'The signature on this package does not match. The package was changed after it '
                f'was signed, or it was not made by {sender.owner or "the key it names"}; '
                'no output saved.')
