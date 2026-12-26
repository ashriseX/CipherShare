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

    # ------------------------------------------------------------ the two HMAC tags
    @classmethod
    def auth_material(cls, header: dict, cipher_bytes: bytes, plaintext_tag: bytes) -> bytes:
        """Everything the package HMAC covers, with lengths so fields cannot run together."""
        head = Codec.canonical(header)
        return (cls.HMAC_LABEL + len(head).to_bytes(4, 'big') + head
                + len(cipher_bytes).to_bytes(8, 'big') + cipher_bytes + plaintext_tag)

    @classmethod
    def _package_tag(cls, key: bytes, header: dict, cipher_bytes: bytes, plaintext_tag: bytes) -> bytes:
        """HMAC over the whole package: any change to it changes this tag."""
        return hmac.new(key, cls.auth_material(header, cipher_bytes, plaintext_tag), hashlib.sha256).digest()

    @classmethod
    def _plaintext_tag(cls, key: bytes, data: bytes) -> bytes:
        """HMAC over the original file: shows that decryption gave it back exactly."""
        return hmac.new(key, cls.PLAINTEXT_LABEL + data, hashlib.sha256).digest()

    # ------------------------------------------------------------ encrypting
    def _seal(self, data, header, metrics, credentials):
        key = HmacKey.parse(credentials.hmac_key)
        settings = (credentials.settings or ClassicalSettings()).validated_for(self.algorithm)
        # 1. The cipher settings travel inside the package, sealed under the
        #    HMAC secret, so the receiver needs that secret and nothing else.
        header['version'] = 2
        watch = Stopwatch()
        header['wrapped_keys'] = SettingsSeal.seal(key, self.algorithm, settings)
        metrics['key_wrap_ms'] = watch.elapsed_ms()
        # 2. The classical cipher (or the chain of three) encrypts the text.
        watch = Stopwatch()
        ciphertext, stage_times = settings.chain_for(self.algorithm).encrypt(data.decode('utf-8'))
        metrics.update(stage_times)
        metrics['cipher_ms'] = watch.elapsed_ms()
        cipher_bytes = ciphertext.encode('utf-8')
        # 3. HMAC-SHA256 protects the original file and the whole package.
        watch = Stopwatch()
        plaintext_tag = self._plaintext_tag(key, data)
        tag = self._package_tag(key, header, cipher_bytes, plaintext_tag)
        metrics['auth_ms'] = watch.elapsed_ms()
        return {'magic': Package.MAGIC, 'header': header, 'ciphertext': Codec.b64(cipher_bytes),
                'plaintext_check': Codec.b64(plaintext_tag), 'tag': Codec.b64(tag)}

    # ------------------------------------------------------------ decrypting
    def _check_hmac(self, package: Package, key: bytes, message: str):
        expected = self._package_tag(key, package.header, package.ciphertext, package.plaintext_check)
        # compare_digest takes the same time whether the tags differ early or late.
        if not hmac.compare_digest(expected, package.tag):
            raise CipherShareError(message)

    def _open(self, package, metrics, credentials):
        key = HmacKey.parse(credentials.hmac_key)
        # 1. Nothing is decrypted until the package HMAC has been checked.
        watch = Stopwatch()
        self._check_hmac(package, key, 'HMAC verification failed. Wrong authentication key or '
                                       'modified package; no output saved.')
        metrics['auth_ms'] = watch.elapsed_ms()
        # 2. The cipher settings: exactly those the sender chose.
        if package.version == 2:
            watch = Stopwatch()
            settings = SettingsSeal.open(key, package)
            metrics['key_unlock_ms'] = watch.elapsed_ms()
        else:   # version 1 carried no settings: the receiver has to supply them
            settings = credentials.settings or ClassicalSettings()
        # 3. The classical cipher decrypts the text.
        try:
            text = package.ciphertext.decode('utf-8')
        except UnicodeDecodeError as ex:
            raise CipherShareError('Authenticated ciphertext is not UTF-8.') from ex
        watch = Stopwatch()
        text, stage_times = settings.chain_for(self.algorithm).decrypt(text)
        metrics.update(stage_times)
        metrics['cipher_ms'] = watch.elapsed_ms()
        data = text.encode('utf-8')
        # 4. The result must be the file the sender encrypted.
        if not hmac.compare_digest(package.plaintext_check, self._plaintext_tag(key, data)):
            raise CipherShareError('Cipher keys did not recover the original file. No output saved.')
        return data

    def _authenticate(self, package, credentials):
        self._check_hmac(package, HmacKey.parse(credentials.hmac_key), 'HMAC verification failed.')
