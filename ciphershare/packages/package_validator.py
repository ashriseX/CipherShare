"""Structural checks applied to every package before anything else looks at it."""
import json
import re

from ..algorithm import Algorithm
from ..codec import Codec
from ..errors import CipherShareError
from ..limits import Limits


class PackageValidator:
    """Rejects anything that is not a well-formed CipherShare package.

    A package arrives from outside (a chat, a download), so nothing in it is
    trusted: every field's type, size and combination is checked here, before
    any key is used on it.
    """

    MAGIC = 'CIPHERSHARE'
    VERSIONS = (1, 2, 3, 4)
    POST_QUANTUM_VERSIONS = (3, 4)
    SIGNED_VERSION = 4          # a post-quantum package that carries its sender's signature
    MLKEM_CIPHERTEXT_BYTES = 1088
    X25519_BYTES = 32
    SIGNATURE_BYTES = {'ed25519': 64, 'mldsa65': 3309}

    @classmethod
    def validate(cls, source) -> dict:
        """Return the package as a dictionary, or raise CipherShareError."""
        try:
            if isinstance(source, str):
                source = source.encode('utf-8')
            if isinstance(source, bytes):
                if len(source) > Limits.MAX_PACKAGE_BYTES:
                    raise CipherShareError('Package exceeds size limit.')
                source = json.loads(source.decode('utf-8'))
            if not isinstance(source, dict):
                raise CipherShareError('Invalid package structure.')
            header = source['header']
            if source.get('magic') != cls.MAGIC or not isinstance(header, dict):
                raise CipherShareError('This is not a CipherShare package.')
            cls._check_header(header)
            post_quantum = header['algorithm'] in Algorithm.POST_QUANTUM
            if len(Codec.unb64(source['ciphertext'])) > Limits.MAX_FILE_BYTES * 4:
                raise CipherShareError('Ciphertext exceeds limit.')
            Codec.unb64(source['tag'])
            if not post_quantum and ('kem' in header or 'recipient_key' in header):
                raise CipherShareError('Only post-quantum packages may contain a key-encapsulation block.')
            if header['algorithm'] in Algorithm.MODERN:
                cls._check_modern(source, header, post_quantum)
            else:
                cls._check_classical(source, header)
            cls._check_signature(source, header)
            # Do not accept header floats, deep JSON trees, or huge metadata strings.
            if len(Codec.canonical(header)) > Limits.MAX_HEADER_BYTES:
                raise CipherShareError('Header exceeds size limit.')
            return source
        except CipherShareError:
            raise   # keep the specific message (CipherShareError is itself a ValueError)
        except (KeyError, TypeError, ValueError, OverflowError, RecursionError) as ex:
            # ValueError also covers bad UTF-8, bad JSON and NaN/Infinity in the header;
            # RecursionError covers absurdly deep JSON nesting.
            raise CipherShareError('Invalid, damaged, or incomplete CipherShare package.') from ex

    @classmethod
    def _check_header(cls, header: dict):
        if type(header.get('version')) is not int or header['version'] not in cls.VERSIONS:
            raise CipherShareError('Unsupported package version.')
        if header['version'] == 2 and header.get('algorithm') == Algorithm.AES:
            raise CipherShareError('Unsupported AES package version.')
        if header.get('algorithm') not in Algorithm.ALL:
            raise CipherShareError('Invalid package algorithm or text encoding.')
        post_quantum = header['algorithm'] in Algorithm.POST_QUANTUM
        # Versions 3 and 4 and the post-quantum modes always go together.
        if (header['version'] in cls.POST_QUANTUM_VERSIONS) != post_quantum:
            raise CipherShareError('Package version does not match its algorithm.')
        if header.get('encoding') != ('binary' if post_quantum else 'utf-8'):
            raise CipherShareError('Invalid package algorithm or text encoding.')
        size = header.get('original_bytes')
        if type(size) is not int or not 0 <= size <= Limits.MAX_FILE_BYTES:
            raise CipherShareError('Invalid original file size in package.')
        name = header.get('original_name')
        if not isinstance(name, str) or len(name) > Limits.MAX_NAME_CHARS:
            raise CipherShareError('Invalid original filename.')

    @classmethod
    def _check_modern(cls, source: dict, header: dict, post_quantum: bool):
        if len(Codec.unb64(source['nonce'])) != 12 or len(Codec.unb64(source['tag'])) != 16:
            raise CipherShareError('Invalid AES-GCM nonce or tag.')
        if not post_quantum:
            return
        block = header.get('kem')
        expected = {'mlkem_ct': cls.MLKEM_CIPHERTEXT_BYTES, 'nonce': 12, 'wrapped_key': 48}
        if header['algorithm'] == Algorithm.PQ_X25519_MLKEM:
            expected['x25519_eph'] = cls.X25519_BYTES
        if not isinstance(block, dict) or set(block) != set(expected):
            raise CipherShareError('Missing or malformed key-encapsulation block.')
        if any(len(Codec.unb64(block[name])) != size for name, size in expected.items()):
            raise CipherShareError('Invalid key-encapsulation parameters.')
        recipient = header.get('recipient_key')
        if not isinstance(recipient, str) or not re.fullmatch(r'[0-9a-f]{64}', recipient):
            raise CipherShareError('Invalid recipient key fingerprint.')

    @classmethod
    def _check_signature(cls, source: dict, header: dict):
        """A version 4 package names its sender and carries both signatures;
        no other package may carry either."""
        if header['version'] != cls.SIGNED_VERSION:
            if 'sender_key' in header or 'signature' in source:
                raise CipherShareError('Only signed post-quantum packages may carry a signature.')
            return
        sender = header.get('sender_key')
        if not isinstance(sender, str) or not re.fullmatch(r'[0-9a-f]{64}', sender):
            raise CipherShareError('Invalid sender key fingerprint.')
        block = source.get('signature')
        if not isinstance(block, dict) or set(block) != set(cls.SIGNATURE_BYTES):
            raise CipherShareError('Missing or malformed signature.')
        if any(len(Codec.unb64(block[name])) != size for name, size in cls.SIGNATURE_BYTES.items()):
            raise CipherShareError('Invalid signature size.')

    @staticmethod
    def _check_classical(source: dict, header: dict):
        if len(Codec.unb64(source['plaintext_check'])) != 32 or len(Codec.unb64(source['tag'])) != 32:
            raise CipherShareError('Invalid HMAC tag fields.')
        if header['version'] == 2:
            sealed = header.get('wrapped_keys')
            if not isinstance(sealed, dict) or set(sealed) != {'salt', 'nonce', 'data'}:
                raise CipherShareError('Missing or malformed encrypted key bundle.')
            if (len(Codec.unb64(sealed['salt'])) != 16
                    or len(Codec.unb64(sealed['nonce'])) != 12
                    or not 16 <= len(Codec.unb64(sealed['data'])) <= 512):
                raise CipherShareError('Invalid encrypted key-bundle parameters.')
        elif 'wrapped_keys' in header:
            raise CipherShareError('Legacy package must not contain a key bundle.')
