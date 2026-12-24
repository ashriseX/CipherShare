"""Engine for the classical ciphers (teaching only)."""
import hashlib
import hmac

from ..algorithm import Algorithm
from ..ciphers.classical_settings import ClassicalSettings
from ..codec import Codec
from ..errors import CipherShareError
from ..keys.hmac_key import HmacKey
from ..packages.package import Package
from ..stopwatch import Stopwatch
from .engine import Engine
from .settings_seal import SettingsSeal


class ClassicalEngine(Engine):
    """Caesar, Vigenère or the three-stage hybrid, with HMAC-SHA256 around it.

    The ciphers themselves are weak on purpose (they are what the attack
    laboratory breaks). The HMAC still detects any change to a package, and in
    version-2 packages the cipher settings travel sealed under the HMAC secret.
    """

    any_file_type = False
    key_kind = 'hmac'
    secure = False

    LABELS = {Algorithm.HYBRID: ('Classical hybrid', 'Caesar, then Vigenère, then columnar transposition.'),
              Algorithm.CAESAR: ('Caesar', 'One fixed shift of the alphabet.'),
              Algorithm.VIGENERE: ('Vigenère', 'A shift that follows a keyword.')}
    HMAC_LABEL = b'CIPHERSHARE-HMAC-v1\x00'
    PLAINTEXT_LABEL = b'CS-PLAINTEXT-v1\x00'

    def __init__(self, algorithm: str = Algorithm.HYBRID):
        if algorithm not in Algorithm.CLASSICAL:
            raise CipherShareError('Unsupported encryption method.')
        self.algorithm = algorithm
        self.label, self.summary = self.LABELS[algorithm]

    @classmethod
    def auth_material(cls, header: dict, cipher_bytes: bytes, plaintext_tag: bytes) -> bytes:
        """Everything the package HMAC covers, with lengths so fields cannot run together."""
        head = Codec.canonical(header)
        return (cls.HMAC_LABEL + len(head).to_bytes(4, 'big') + head
                + len(cipher_bytes).to_bytes(8, 'big') + cipher_bytes + plaintext_tag)

    @classmethod
    def _plaintext_tag(cls, key: bytes, data: bytes) -> bytes:
        return hmac.new(key, cls.PLAINTEXT_LABEL + data, hashlib.sha256).digest()

    def _seal(self, data, text, header, metrics, credentials):
        key = HmacKey.parse(credentials.hmac_key)
        settings = (credentials.settings or ClassicalSettings()).validated_for(self.algorithm)
        # Version 2 leaves the cipher stages unchanged. Only the sender-selected
        # settings are sealed, so the recipient needs the HMAC secret, not the settings.
        header['version'] = 2
        watch = Stopwatch()
        header['wrapped_keys'] = SettingsSeal.seal(key, self.algorithm, settings)
        metrics['key_wrap_ms'] = watch.elapsed_ms()
        watch = Stopwatch()
        ciphertext, stage_times = settings.chain_for(self.algorithm).encrypt(text)
        metrics.update(stage_times)
        metrics['cipher_ms'] = watch.elapsed_ms()
        cipher_bytes = ciphertext.encode('utf-8')
        watch = Stopwatch()
        plaintext_tag = self._plaintext_tag(key, data)
        tag = hmac.new(key, self.auth_material(header, cipher_bytes, plaintext_tag), hashlib.sha256).digest()
        metrics['auth_ms'] = watch.elapsed_ms()
        return {'magic': Package.MAGIC, 'header': header, 'ciphertext': Codec.b64(cipher_bytes),
                'plaintext_check': Codec.b64(plaintext_tag), 'tag': Codec.b64(tag)}

    def _check_hmac(self, package: Package, key: bytes, message: str):
        expected = hmac.new(key, self.auth_material(package.header, package.ciphertext,
                                                    package.plaintext_check), hashlib.sha256).digest()
        if not hmac.compare_digest(expected, package.tag):
            raise CipherShareError(message)

    def _open(self, package, metrics, credentials):
        key = HmacKey.parse(credentials.hmac_key)
        watch = Stopwatch()
        self._check_hmac(package, key, 'HMAC verification failed. Wrong authentication key or '
                                       'modified package; no output saved.')
        metrics['auth_ms'] = watch.elapsed_ms()
        if package.version == 2:
            # Restore exactly the settings the sender chose while encrypting.
            watch = Stopwatch()
            settings = SettingsSeal.open(key, package)
            metrics['key_unlock_ms'] = watch.elapsed_ms()
        else:   # version 1 carried no settings: the receiver has to supply them
            settings = credentials.settings or ClassicalSettings()
        try:
            text = package.ciphertext.decode('utf-8')
        except UnicodeDecodeError as ex:
            raise CipherShareError('Authenticated ciphertext is not UTF-8.') from ex
        watch = Stopwatch()
        text, stage_times = settings.chain_for(self.algorithm).decrypt(text)
        metrics.update(stage_times)
        metrics['cipher_ms'] = watch.elapsed_ms()
        data = text.encode('utf-8')
        if not hmac.compare_digest(package.plaintext_check, self._plaintext_tag(key, data)):
            raise CipherShareError('Cipher keys did not recover the original file. No output saved.')
        return data

    def _authenticate(self, package, credentials):
        self._check_hmac(package, HmacKey.parse(credentials.hmac_key), 'HMAC verification failed.')
