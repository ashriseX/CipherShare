"""Sealing of the classical cipher settings inside a version-2 package."""
import json
import secrets

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from ..ciphers.classical_settings import ClassicalSettings
from ..codec import Codec
from ..errors import CipherShareError
from ..packages.package import Package


class SettingsSeal:
    """Encrypts the sender's Caesar, Vigenère and transposition settings under a
    key derived from the HMAC secret, so the receiver needs that secret only.

    Nothing about the ciphers themselves changes; the settings are merely
    carried along, encrypted and authenticated with AES-256-GCM.
    """

    HKDF_INFO = b'CipherShare-classical-key-wrap-v2'
    ASSOCIATED_DATA = b'CipherShare-wrapped-classical-settings-v2'

    @classmethod
    def _wrapping_key(cls, auth_key: bytes, salt: bytes) -> bytes:
        return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt,
                    info=cls.HKDF_INFO).derive(auth_key)

    @classmethod
    def seal(cls, auth_key: bytes, algorithm: str, settings: ClassicalSettings) -> dict:
        salt = secrets.token_bytes(16)
        nonce = secrets.token_bytes(12)
        encrypted = AESGCM(cls._wrapping_key(auth_key, salt)).encrypt(
            nonce, Codec.canonical(settings.sealed_form(algorithm)), cls.ASSOCIATED_DATA)
        return {'salt': Codec.b64(salt), 'nonce': Codec.b64(nonce), 'data': Codec.b64(encrypted)}

    @classmethod
    def open(cls, auth_key: bytes, package: Package) -> ClassicalSettings:
        """Only called after the complete package HMAC has already been verified."""
        sealed = package.header['wrapped_keys']
        try:
            key = cls._wrapping_key(auth_key, Codec.unb64(sealed['salt']))
            settings = json.loads(AESGCM(key).decrypt(
                Codec.unb64(sealed['nonce']), Codec.unb64(sealed['data']), cls.ASSOCIATED_DATA))
            return ClassicalSettings.from_sealed_form(package.algorithm, settings)
        except (InvalidTag, KeyError, ValueError, TypeError, UnicodeError) as ex:
            raise CipherShareError(
                'Could not unlock the encryption settings. Wrong key or damaged package.') from ex
