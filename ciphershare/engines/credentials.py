"""Everything an engine may need from the user to lock or open a package."""
from dataclasses import dataclass
from typing import Optional

from ..ciphers.classical_settings import ClassicalSettings
from ..keys.key_pair import KeyPair
from ..keys.public_key import PublicKey


@dataclass(frozen=True)
class Credentials:
    """Each engine reads only the fields it uses.

    hmac_key      classical engines: the shared secret, 64 hex characters
    settings      classical engines: the sender's cipher settings (and the
                  receiver's, for version-1 packages that do not carry them)
    aes_key       AES-256-GCM engine: the shared key, base64
    recipient     post-quantum engines, encrypting: the receiver's public key
    signer        post-quantum engines, encrypting: the sender's unlocked key
                  pair, when the package is to be signed
    private_key   post-quantum engines, decrypting: the receiver's unlocked key pair
    sender        post-quantum engines, decrypting a signed package: the public
                  key of the sender it names, when this computer has it.
                  Without it the signature is left unchecked.
    """

    hmac_key: str = ''
    aes_key: str = ''
    settings: Optional[ClassicalSettings] = None
    recipient: Optional[PublicKey] = None
    signer: Optional[KeyPair] = None
    private_key: Optional[KeyPair] = None
    sender: Optional[PublicKey] = None
