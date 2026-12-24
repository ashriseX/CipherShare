"""Locking a file key to a recipient's public key."""
import hashlib
import secrets

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from ..algorithm import Algorithm
from ..codec import Codec
from ..errors import CipherShareError
from ..keys.key_pair import KeyPair
from ..keys.post_quantum_support import PostQuantumSupport
from ..keys.public_key import PublicKey


class FileKeyEnvelope:
    """The key-encapsulation block of a post-quantum package.

    Every package has its own random AES-256 file key. This class locks that
    key to the recipient:

        MLKEM768_AES_256_GCM         with the ML-KEM-768 shared secret
        X25519_MLKEM768_AES_256_GCM  with the ML-KEM-768 secret followed by an
                                     X25519 secret, so an attacker must break
                                     both to learn the file key

    The shared secret goes through HKDF-SHA256 together with the mode, the
    ML-KEM ciphertext, the sender's one-time X25519 key and the recipient's
    fingerprint, so none of them can be swapped for another value.
    """

    LABEL = b'CipherShare-PQ-file-key-wrap-v3'

    @classmethod
    def _wrapping_key(cls, algorithm, shared_secret, mlkem_ct, x25519_ephemeral, fingerprint) -> bytes:
        transcript = hashlib.sha256(mlkem_ct + x25519_ephemeral + bytes.fromhex(fingerprint)).digest()
        info = cls.LABEL + b'\x00' + algorithm.encode('ascii') + b'\x00' + transcript
        return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(shared_secret)

    @classmethod
    def seal(cls, algorithm: str, recipient: PublicKey, file_key: bytes) -> dict:
        """Lock a 32-byte file key to the recipient's public key."""
        PostQuantumSupport.require()
        try:
            shared, mlkem_ct = recipient.encapsulate()
            ephemeral = b''
            if algorithm == Algorithm.PQ_X25519_MLKEM:
                x25519 = PostQuantumSupport.x25519
                one_time = x25519.X25519PrivateKey.generate()
                ephemeral = one_time.public_key().public_bytes_raw()
                # ML-KEM secret first, then X25519: either one alone keeps the result secret.
                shared += one_time.exchange(x25519.X25519PublicKey.from_public_bytes(recipient.x25519))
        except (ValueError, TypeError) as ex:
            raise CipherShareError('The recipient public key cannot be used for encryption.') from ex
        nonce = secrets.token_bytes(12)
        wrapping_key = cls._wrapping_key(algorithm, shared, mlkem_ct, ephemeral, recipient.fingerprint)
        block = {'mlkem_ct': Codec.b64(mlkem_ct), 'nonce': Codec.b64(nonce),
                 'wrapped_key': Codec.b64(AESGCM(wrapping_key).encrypt(nonce, file_key, cls.LABEL))}
        if ephemeral:
            block['x25519_eph'] = Codec.b64(ephemeral)
        return block

    @classmethod
    def open(cls, algorithm: str, key_pair: KeyPair, block: dict) -> bytes:
        """Recover the file key with the private key.

        ML-KEM never reports a bad ciphertext itself: it returns an unrelated
        secret, so a wrong key or an altered block is caught by the AES-GCM tag
        on the locked file key.
        """
        PostQuantumSupport.require()
        try:
            mlkem_ct = Codec.unb64(block['mlkem_ct'])
            shared = key_pair.decapsulate(mlkem_ct)
            ephemeral = b''
            if algorithm == Algorithm.PQ_X25519_MLKEM:
                ephemeral = Codec.unb64(block['x25519_eph'])
                shared += key_pair.exchange(ephemeral)
            wrapping_key = cls._wrapping_key(algorithm, shared, mlkem_ct, ephemeral, key_pair.fingerprint)
            return AESGCM(wrapping_key).decrypt(Codec.unb64(block['nonce']),
                                                Codec.unb64(block['wrapped_key']), cls.LABEL)
        except (InvalidTag, ValueError, TypeError, KeyError) as ex:
            raise CipherShareError('Could not unlock the file key. Wrong private key or modified '
                                   'package; no output saved.') from ex
