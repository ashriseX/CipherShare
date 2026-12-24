"""Whether this computer can run the post-quantum engines."""
import cryptography

from ..errors import CipherShareError

# ML-KEM arrived in recent `cryptography` releases and also needs an OpenSSL
# build that includes it. Older installs keep every other engine working; the
# post-quantum ones then explain how to upgrade instead of crashing.
try:
    from cryptography.hazmat.primitives.asymmetric import mlkem, x25519
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
    mlkem.MLKEM768PrivateKey.generate()
    _available = True
except Exception:
    mlkem = x25519 = Scrypt = None
    _available = False

# Signing needs ML-DSA as well. It is looked for separately, so an install that
# has ML-KEM but no ML-DSA still encrypts and decrypts; it only cannot sign.
try:
    from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa
    mldsa.MLDSA65PrivateKey.generate()
    _signing = _available
except Exception:
    ed25519 = mldsa = None
    _signing = False


class PostQuantumSupport:
    """The ML-KEM, X25519, scrypt, ML-DSA and Ed25519 primitives, when the
    install provides them."""

    available = _available
    mlkem = mlkem
    x25519 = x25519
    Scrypt = Scrypt
    signing_available = _signing
    mldsa = mldsa
    ed25519 = ed25519
    library_version = cryptography.__version__

    @classmethod
    def require(cls):
        if not cls.available:
            raise CipherShareError(
                'Post-quantum modes need ML-KEM, which the installed "cryptography" '
                f'package ({cls.library_version}) does not provide. Upgrade it with:\n\n'
                '    python -m pip install --upgrade cryptography')

    @classmethod
    def require_signing(cls):
        cls.require()
        if not cls.signing_available:
            raise CipherShareError(
                'Signing needs ML-DSA, which the installed "cryptography" '
                f'package ({cls.library_version}) does not provide. Upgrade it with:\n\n'
                '    python -m pip install --upgrade cryptography')
