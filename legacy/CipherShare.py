#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
CipherShare — Complete standalone Python application (ONE FILE).

SETUP (Windows / macOS / Linux):
    python -m pip install cryptography matplotlib

RUN:
    python CipherShare.py

Includes:
  - Caesar, Vigenere, and 3-stage classical hybrid encryption
  - Independent AES-256-GCM encrypted file packages
  - POST-QUANTUM public-key packages (version 3) for ANY file type:
      MLKEM768_AES_256_GCM         ML-KEM-768 (FIPS 203) protects the file key
      X25519_MLKEM768_AES_256_GCM  ML-KEM-768 combined with X25519, so the file
                                   stays private unless BOTH are broken
    The receiver makes a key pair once and hands out the public key file; no
    secret key is ever sent. Needs a `cryptography` release that includes ML-KEM.
  - HMAC-SHA256 verification and rejection of altered packages
  - Sender selects Caesar/Vigenère/transposition/HMAC; receiver enters only
    the HMAC key, which unlocks authenticated AES-GCM-wrapped cipher settings
    in NEW version 2 classical packages. Legacy version 1 files still work.
  - Open selected WhatsApp recipient chat for MANUAL document attachment
  - Authorized educational key-recovery attack simulator
  - Hybrid vs AES-GCM benchmarking, frequency analysis, plots, and CSV
  - Tamper simulator and graphical desktop interface

Classical cryptography here is for teaching, not real data security.
Secret keys MUST be provided to recipients through a trusted separate channel.
The Share button opens only a WhatsApp chat; you attach and send the file manually.
No Meta developer account, Selenium, or WhatsApp API is required.
"""
from __future__ import annotations

import importlib.util
import sys

# Say plainly which package is missing instead of ending in a bare traceback.
_missing = [name for name in ('cryptography', 'matplotlib')
            if importlib.util.find_spec(name) is None]
if _missing and __name__ == '__main__':
    _help = ('CipherShare cannot start: missing Python package(s): ' + ', '.join(_missing) + '.\n\n'
             'Install them with:\n\n    python -m pip install cryptography matplotlib\n\n'
             'Python in use: ' + sys.executable)
    try:  # a double-clicked script has no console window to read
        import tkinter
        from tkinter import messagebox as _box
        _root = tkinter.Tk(); _root.withdraw()
        _box.showerror('CipherShare', _help); _root.destroy()
    except Exception:
        pass
    sys.exit(_help)


# ============================================================================
# CRYPTOGRAPHY & PACKAGE HANDLING
# ============================================================================
import base64
import binascii
from datetime import datetime, timezone
import hashlib
import hmac
import json
from pathlib import Path
import re
import secrets
import string
from time import perf_counter_ns
import unicodedata

import cryptography
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes

# ML-KEM arrived in recent `cryptography` releases and also needs an OpenSSL
# build that includes it. Older installs keep every other mode working; the
# post-quantum modes then explain how to upgrade instead of crashing.
try:
    from cryptography.hazmat.primitives.asymmetric import mlkem, x25519
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
    mlkem.MLKEM768PrivateKey.generate()
    PQ_SUPPORTED = True
except Exception:
    mlkem = x25519 = Scrypt = None
    PQ_SUPPORTED = False

MAGIC = 'CIPHERSHARE'
VERSION = 1  # Old package/AES version. New classical packages use header version 2.
HYBRID = 'HYBRID_V1'
AES = 'AES_256_GCM'
CAESAR = 'CAESAR_V1'
VIGENERE = 'VIGENERE_V1'
# Post-quantum public-key modes (header version 3). "HYBRID_V1" above is the
# three-stage CLASSICAL cipher; the combined X25519 + ML-KEM mode is a different
# idea, so it is never called "hybrid" in this file or on screen.
PQ_MLKEM = 'MLKEM768_AES_256_GCM'
PQ_X25519_MLKEM = 'X25519_MLKEM768_AES_256_GCM'
PQ_METHODS = (PQ_MLKEM, PQ_X25519_MLKEM)
MODERN_METHODS = (AES,) + PQ_METHODS   # binary ciphertext + AES-GCM tag
MAX_FILE_BYTES = 8 * 1024 * 1024
MAX_PACKAGE_BYTES = 20 * 1024 * 1024
METHODS = (HYBRID, AES, CAESAR, VIGENERE) + PQ_METHODS

PUBLIC_KEY_MAGIC = 'CIPHERSHARE-PUBLIC-KEY'
PRIVATE_KEY_MAGIC = 'CIPHERSHARE-PRIVATE-KEY'
KEY_FILE_VERSION = 1
MAX_KEY_FILE_BYTES = 16 * 1024
MLKEM_PUBLIC_BYTES = 1184      # ML-KEM-768 encapsulation key
MLKEM_CIPHERTEXT_BYTES = 1088  # ML-KEM-768 ciphertext
MLKEM_SEED_BYTES = 64          # ML-KEM-768 private seed (d || z)
X25519_BYTES = 32
MIN_PASSPHRASE_CHARS = 8
SCRYPT_N = 2 ** 17             # about 128 MiB and a third of a second per unlock
SCRYPT_ALLOWED_N = (2 ** 15, 2 ** 16, 2 ** 17, 2 ** 18)

class CipherShareError(ValueError):
    """A readable validation, decryption, or authentication error."""


def elapsed_ms(start):
    return (perf_counter_ns() - start) / 1_000_000


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=False,
                      allow_nan=False).encode('utf-8')


def b64(data: bytes):
    return base64.b64encode(data).decode('ascii')


def unb64(value: str):
    if not isinstance(value, str):
        raise CipherShareError('Invalid base64 field in package.')
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as ex:
        raise CipherShareError('Damaged or invalid base64 data.') from ex


def validate_keyword(key: str, label: str = 'Keyword') -> str:
    key = (key or '').strip().upper()
    if not re.fullmatch(r'[A-Z]{1,64}', key):
        raise CipherShareError(f'{label} must contain 1–64 English letters (A–Z) only.')
    return key


def validate_shift(shift) -> int:
    try:
        if isinstance(shift, bool) or not re.fullmatch(r'\d{1,2}', str(shift).strip()):
            raise ValueError()
        n = int(shift)
    except (TypeError, ValueError):
        raise CipherShareError('Caesar shift must be an integer from 0 to 25.')
    if not 0 <= n <= 25:
        raise CipherShareError('Caesar shift must be an integer from 0 to 25.')
    return n


def shift_letter(ch: str, delta: int) -> str:
    if 'A' <= ch <= 'Z':
        return chr((ord(ch) - 65 + delta) % 26 + 65)
    if 'a' <= ch <= 'z':
        return chr((ord(ch) - 97 + delta) % 26 + 97)
    return ch


def caesar_transform(text: str, shift: int, decrypt=False) -> str:
    shift = validate_shift(shift)
    if decrypt:
        shift = -shift
    return ''.join(shift_letter(c, shift) for c in text)


def vigenere_transform(text: str, keyword: str, decrypt=False) -> str:
    keyword = validate_keyword(keyword, 'Vigenère keyword')
    shifts = [ord(c) - 65 for c in keyword]
    out = []
    i = 0
    for c in text:
        if ('A' <= c <= 'Z') or ('a' <= c <= 'z'):
            shift = shifts[i % len(shifts)] * (-1 if decrypt else 1)
            out.append(shift_letter(c, shift))
            i += 1
        else:
            out.append(c)
    return ''.join(out)


def transposition_order(keyword: str):
    keyword = validate_keyword(keyword, 'Transposition keyword')
    return sorted(range(len(keyword)), key=lambda i: (keyword[i], i))


def columnar_encrypt(text: str, keyword: str) -> str:
    count = len(validate_keyword(keyword, 'Transposition keyword'))
    return ''.join(text[column::count] for column in transposition_order(keyword))


def columnar_decrypt(text: str, keyword: str) -> str:
    count = len(validate_keyword(keyword, 'Transposition keyword'))
    q, r = divmod(len(text), count)
    lengths = [q + (i < r) for i in range(count)]
    cols = [''] * count
    start = 0
    for col in transposition_order(keyword):
        n = lengths[col]
        cols[col] = text[start:start+n]
        start += n
    return ''.join(cols[c][r] for r in range(q + (r > 0)) for c in range(count)
                   if r < len(cols[c]))


def encrypt_classical(text: str, method: str, shift: int, vigenere_key: str,
                      transposition_key: str):
    timings = {'caesar_ms': 0.0, 'vigenere_ms': 0.0, 'transposition_ms': 0.0}
    if method in (HYBRID, CAESAR):
        start = perf_counter_ns()
        text = caesar_transform(text, shift)
        timings['caesar_ms'] = elapsed_ms(start)
    if method in (HYBRID, VIGENERE):
        start = perf_counter_ns()
        text = vigenere_transform(text, vigenere_key)
        timings['vigenere_ms'] = elapsed_ms(start)
    if method == HYBRID:
        start = perf_counter_ns()
        text = columnar_encrypt(text, transposition_key)
        timings['transposition_ms'] = elapsed_ms(start)
    return text, timings


def decrypt_classical(text: str, method: str, shift: int, vigenere_key: str,
                      transposition_key: str):
    timings = {'caesar_ms': 0.0, 'vigenere_ms': 0.0, 'transposition_ms': 0.0}
    if method == HYBRID:
        start = perf_counter_ns()
        text = columnar_decrypt(text, transposition_key)
        timings['transposition_ms'] = elapsed_ms(start)
    if method in (HYBRID, VIGENERE):
        start = perf_counter_ns()
        text = vigenere_transform(text, vigenere_key, decrypt=True)
        timings['vigenere_ms'] = elapsed_ms(start)
    if method in (HYBRID, CAESAR):
        start = perf_counter_ns()
        text = caesar_transform(text, shift, decrypt=True)
        timings['caesar_ms'] = elapsed_ms(start)
    return text, timings


def new_classical_keys():
    alphabet = string.ascii_uppercase
    return {
        'shift': secrets.randbelow(25) + 1,
        'vigenere': ''.join(secrets.choice(alphabet) for _ in range(6)),
        'transposition': ''.join(secrets.choice(alphabet) for _ in range(6)),
        'hmac': secrets.token_hex(32),
    }


def new_aes_key():
    return b64(AESGCM.generate_key(bit_length=256))


def auth_key_from_hex(key: str) -> bytes:
    try:
        binary = bytes.fromhex((key or '').strip())
    except ValueError as ex:
        raise CipherShareError('Authentication key must be 64 hexadecimal characters.') from ex
    if len(binary) != 32:
        raise CipherShareError('Authentication key must be 64 hexadecimal characters.')
    return binary


def aes_key_from_b64(key: str) -> bytes:
    binary = unb64((key or '').strip())
    if len(binary) != 32:
        raise CipherShareError('AES-256 key must be a base64-encoded 32-byte key.')
    return binary


def wrap_classical_settings(auth_key: bytes, method: str, shift, vig, trans):
    """Seal sender-chosen cipher settings under a KEY-WRAPPING key derived from
    the existing HMAC secret. No settings are derived or changed here.
    """
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(12)
    wrapping_key = HKDF(algorithm=hashes.SHA256(), length=32, salt=salt,
                        info=b'CipherShare-classical-key-wrap-v2').derive(auth_key)
    settings = {'shift': shift if method in (HYBRID, CAESAR) else 0,
                'vigenere': vig if method in (HYBRID, VIGENERE) else '',
                'transposition': trans if method == HYBRID else ''}
    encrypted = AESGCM(wrapping_key).encrypt(
        nonce, canonical(settings), b'CipherShare-wrapped-classical-settings-v2')
    return {'salt': b64(salt), 'nonce': b64(nonce), 'data': b64(encrypted)}


def unwrap_classical_settings(auth_key: bytes, package):
    """Only called after the complete package HMAC has already been verified."""
    sealed = package['header']['wrapped_keys']
    wrapping_key = HKDF(algorithm=hashes.SHA256(), length=32,
                        salt=unb64(sealed['salt']),
                        info=b'CipherShare-classical-key-wrap-v2').derive(auth_key)
    try:
        settings = json.loads(AESGCM(wrapping_key).decrypt(
            unb64(sealed['nonce']), unb64(sealed['data']),
            b'CipherShare-wrapped-classical-settings-v2'))
        method = package['header']['algorithm']
        shift = validate_shift(settings['shift']) if method in (HYBRID, CAESAR) else 0
        vig = validate_keyword(settings['vigenere']) if method in (HYBRID, VIGENERE) else 'A'
        trans = validate_keyword(settings['transposition']) if method == HYBRID else 'A'
        return shift, vig, trans
    except (InvalidTag, KeyError, ValueError, TypeError, UnicodeError,
            json.JSONDecodeError) as ex:
        raise CipherShareError('Could not unlock the encryption settings. Wrong key or damaged package.') from ex


# ---------------------------------------------------------------------------
# POST-QUANTUM KEY PAIRS AND FILE-KEY PROTECTION (package version 3)
#
# A key pair holds an ML-KEM-768 key and an X25519 key. The public halves go in
# a .cspub file that may be sent to anyone; the private halves stay in a .cskey
# file sealed under a passphrase. Every package gets its own random AES-256
# file key, which is locked to the recipient's public key:
#
#   MLKEM768_AES_256_GCM          ML-KEM-768 shared secret only
#   X25519_MLKEM768_AES_256_GCM   ML-KEM-768 secret || X25519 secret, so an
#                                 attacker must break both to learn the file key
#
# Public-key encryption says nothing about WHO made a package: anyone holding
# the public key can create one. It protects secrecy and detects changes.
# ---------------------------------------------------------------------------
PQ_WRAP_LABEL = b'CipherShare-PQ-file-key-wrap-v3'
PRIVATE_KEY_LABEL = b'CipherShare-private-key-v1'
FINGERPRINT_LABEL = b'CipherShare-key-fingerprint-v1\x00'


def require_pq():
    if not PQ_SUPPORTED:
        raise CipherShareError(
            'Post-quantum modes need ML-KEM, which the installed "cryptography" '
            f'package ({cryptography.__version__}) does not provide. Upgrade it with:\n\n'
            '    python -m pip install --upgrade cryptography')


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec='seconds')


def fingerprint_hex(mlkem_public: bytes, x25519_public: bytes) -> str:
    """SHA-256 over both public keys: the value two people compare to be sure a
    public key file was not swapped on the way."""
    return hashlib.sha256(FINGERPRINT_LABEL + mlkem_public + x25519_public).hexdigest()


def format_fingerprint(digest: str, separator: str = '\n') -> str:
    text = digest.upper()
    groups = [text[i:i + 4] for i in range(0, len(text), 4)]
    half = len(groups) // 2
    return ' '.join(groups[:half]) + separator + ' '.join(groups[half:])


def validate_owner(owner) -> str:
    owner = ' '.join(str(owner or '').split())
    if not 1 <= len(owner) <= 60 or not owner.isprintable():
        raise CipherShareError('Key owner name must contain 1–60 printable characters.')
    return owner


def passphrase_bytes(passphrase, creating=False) -> bytes:
    if not isinstance(passphrase, str) or not passphrase:
        raise CipherShareError('Enter the passphrase for the private key.')
    if len(passphrase) > 256:
        raise CipherShareError('Passphrase must contain at most 256 characters.')
    if creating and len(passphrase) < MIN_PASSPHRASE_CHARS:
        raise CipherShareError(f'Passphrase must contain at least {MIN_PASSPHRASE_CHARS} characters.')
    # The same passphrase typed on another keyboard or system must give the same bytes.
    return unicodedata.normalize('NFKC', passphrase).encode('utf-8')


def checked_public_key(mlkem_public, x25519_public, owner='', created=''):
    """Validate raw public keys and return the record used everywhere else.
    The owner name is only a label; the fingerprint is what identifies a key."""
    require_pq()
    try:
        if len(mlkem_public) != MLKEM_PUBLIC_BYTES or len(x25519_public) != X25519_BYTES:
            raise ValueError('wrong public key length')
        mlkem.MLKEM768PublicKey.from_public_bytes(mlkem_public)
        x25519.X25519PublicKey.from_public_bytes(x25519_public)
    except (ValueError, TypeError) as ex:
        raise CipherShareError('This is not a valid CipherShare public key.') from ex
    return {'owner': owner, 'created_utc': created, 'mlkem768': bytes(mlkem_public),
            'x25519': bytes(x25519_public),
            'fingerprint': fingerprint_hex(mlkem_public, x25519_public)}


def identity_from_secrets(owner, created, mlkem_seed, x25519_private):
    """Rebuild the public half from the private material, so the two always agree."""
    require_pq()
    try:
        if len(mlkem_seed) != MLKEM_SEED_BYTES or len(x25519_private) != X25519_BYTES:
            raise ValueError('wrong private key length')
        kem = mlkem.MLKEM768PrivateKey.from_seed_bytes(mlkem_seed)
        ecdh = x25519.X25519PrivateKey.from_private_bytes(x25519_private)
    except (ValueError, TypeError) as ex:
        raise CipherShareError('Invalid private key material.') from ex
    identity = checked_public_key(kem.public_key().public_bytes_raw(),
                                  ecdh.public_key().public_bytes_raw(), owner, created)
    identity.update(mlkem_seed=bytes(mlkem_seed), x25519_private=bytes(x25519_private))
    return identity


def generate_identity(owner):
    """New ML-KEM-768 + X25519 key pair. The result holds PRIVATE key material."""
    require_pq()
    owner = validate_owner(owner)
    return identity_from_secrets(owner, utc_now(),
                                 mlkem.MLKEM768PrivateKey.generate().private_bytes_raw(),
                                 x25519.X25519PrivateKey.generate().private_bytes_raw())


def public_part(key):
    return {name: key[name] for name in ('owner', 'created_utc', 'mlkem768', 'x25519', 'fingerprint')}


def public_key_document(key):
    return {'magic': PUBLIC_KEY_MAGIC, 'version': KEY_FILE_VERSION, 'owner': key['owner'],
            'created_utc': key['created_utc'], 'mlkem768': b64(key['mlkem768']),
            'x25519': b64(key['x25519'])}


def _key_document(source, magic, other_magic, wrong_kind_message, kind):
    if isinstance(source, bytes):
        if len(source) > MAX_KEY_FILE_BYTES:
            raise CipherShareError('Key file exceeds size limit.')
        source = json.loads(source.decode('utf-8'))
    if not isinstance(source, dict):
        raise CipherShareError(f'This is not a CipherShare {kind} key file.')
    if source.get('magic') == other_magic:
        raise CipherShareError(wrong_kind_message)
    if source.get('magic') != magic:
        raise CipherShareError(f'This is not a CipherShare {kind} key file.')
    if source.get('version') != KEY_FILE_VERSION:
        raise CipherShareError('Unsupported key file version.')
    return source


def parse_public_key(source):
    """Read a .cspub document (file bytes or parsed JSON)."""
    require_pq()
    try:
        source = _key_document(source, PUBLIC_KEY_MAGIC, PRIVATE_KEY_MAGIC,
                               'This is a PRIVATE key file. Choose the public key file (.cspub) instead.',
                               'public')
        return checked_public_key(unb64(source['mlkem768']), unb64(source['x25519']),
                                  validate_owner(source.get('owner')),
                                  str(source.get('created_utc', ''))[:40])
    except CipherShareError:
        raise
    except (KeyError, TypeError, ValueError, RecursionError) as ex:
        raise CipherShareError('Invalid or damaged public key file.') from ex


def _passphrase_key(passphrase: bytes, kdf) -> bytes:
    return Scrypt(salt=unb64(kdf['salt']), length=32, n=kdf['n'], r=kdf['r'],
                  p=kdf['p']).derive(passphrase)


def private_key_document(identity, passphrase):
    """Seal the private halves under a passphrase (scrypt, then AES-256-GCM)."""
    require_pq()
    secret = passphrase_bytes(passphrase, creating=True)
    kdf = {'name': 'scrypt', 'n': SCRYPT_N, 'r': 8, 'p': 1, 'salt': b64(secrets.token_bytes(16))}
    nonce = secrets.token_bytes(12)
    sealed = AESGCM(_passphrase_key(secret, kdf)).encrypt(
        nonce, identity['mlkem_seed'] + identity['x25519_private'],
        PRIVATE_KEY_LABEL + bytes.fromhex(identity['fingerprint']))
    return {'magic': PRIVATE_KEY_MAGIC, 'version': KEY_FILE_VERSION, 'owner': identity['owner'],
            'created_utc': identity['created_utc'], 'fingerprint': identity['fingerprint'],
            'kdf': kdf, 'nonce': b64(nonce), 'sealed': b64(sealed)}


def open_private_key(source, passphrase):
    """Unlock a .cskey document (file bytes or parsed JSON) with its passphrase."""
    require_pq()
    try:
        source = _key_document(source, PRIVATE_KEY_MAGIC, PUBLIC_KEY_MAGIC,
                               'This is a PUBLIC key file. Choose your private key file (.cskey) instead.',
                               'private')
        kdf = source['kdf']
        claimed = source['fingerprint']
        # Fixed choices only: a hostile key file must not be able to demand huge memory.
        if (not isinstance(kdf, dict) or kdf.get('name') != 'scrypt'
                or type(kdf.get('n')) is not int or kdf['n'] not in SCRYPT_ALLOWED_N
                or type(kdf.get('r')) is not int or kdf['r'] != 8
                or type(kdf.get('p')) is not int or kdf['p'] != 1
                or len(unb64(kdf['salt'])) != 16):
            raise CipherShareError('Unsupported private key protection settings.')
        nonce, sealed = unb64(source['nonce']), unb64(source['sealed'])
        if (len(nonce) != 12 or len(sealed) != MLKEM_SEED_BYTES + X25519_BYTES + 16
                or not isinstance(claimed, str) or not re.fullmatch(r'[0-9a-f]{64}', claimed)):
            raise CipherShareError('Invalid or damaged private key file.')
        key = _passphrase_key(passphrase_bytes(passphrase), kdf)
        try:
            secret = AESGCM(key).decrypt(nonce, sealed, PRIVATE_KEY_LABEL + bytes.fromhex(claimed))
        except InvalidTag as ex:
            raise CipherShareError('Wrong passphrase, or the private key file has been modified.') from ex
        identity = identity_from_secrets(validate_owner(source.get('owner')),
                                         str(source.get('created_utc', ''))[:40],
                                         secret[:MLKEM_SEED_BYTES], secret[MLKEM_SEED_BYTES:])
        if identity['fingerprint'] != claimed:
            raise CipherShareError('Private key file is inconsistent; do not use it.')
        return identity
    except CipherShareError:
        raise
    except (KeyError, TypeError, ValueError, RecursionError) as ex:
        raise CipherShareError('Invalid or damaged private key file.') from ex


def _read_key_file(path) -> bytes:
    path = Path(path)
    try:
        if path.stat().st_size > MAX_KEY_FILE_BYTES:
            raise CipherShareError('Key file exceeds size limit.')
        return path.read_bytes()
    except OSError:
        raise CipherShareError(f'Key file not found or not readable: {path.name}') from None


def load_public_key(path):
    return parse_public_key(_read_key_file(path))


def load_private_key(path, passphrase):
    return open_private_key(_read_key_file(path), passphrase)


def _pq_wrapping_key(method, shared_secret, mlkem_ct, x25519_ephemeral, recipient_fingerprint):
    """Derive the key that locks the file key. Besides the shared secret(s) it is
    bound to the mode, the ML-KEM ciphertext, the sender's one-time X25519 key and
    the recipient's key pair, so none of them can be swapped for another value."""
    transcript = hashlib.sha256(mlkem_ct + x25519_ephemeral
                                + bytes.fromhex(recipient_fingerprint)).digest()
    info = PQ_WRAP_LABEL + b'\x00' + method.encode('ascii') + b'\x00' + transcript
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(shared_secret)


def pq_seal_file_key(method, recipient, file_key: bytes):
    """Lock a 32-byte file key to the recipient's public key."""
    require_pq()
    try:
        shared, mlkem_ct = mlkem.MLKEM768PublicKey.from_public_bytes(
            recipient['mlkem768']).encapsulate()
        ephemeral = b''
        if method == PQ_X25519_MLKEM:
            one_time = x25519.X25519PrivateKey.generate()
            ephemeral = one_time.public_key().public_bytes_raw()
            # ML-KEM secret first, then X25519: either one alone keeps the result secret.
            shared += one_time.exchange(x25519.X25519PublicKey.from_public_bytes(recipient['x25519']))
    except (ValueError, TypeError, KeyError) as ex:
        raise CipherShareError('The recipient public key cannot be used for encryption.') from ex
    nonce = secrets.token_bytes(12)
    wrapping_key = _pq_wrapping_key(method, shared, mlkem_ct, ephemeral, recipient['fingerprint'])
    block = {'mlkem_ct': b64(mlkem_ct), 'nonce': b64(nonce),
             'wrapped_key': b64(AESGCM(wrapping_key).encrypt(nonce, file_key, PQ_WRAP_LABEL))}
    if ephemeral:
        block['x25519_eph'] = b64(ephemeral)
    return block


def pq_open_file_key(method, identity, block) -> bytes:
    """Recover the file key with the private key. ML-KEM never reports a bad
    ciphertext itself: it returns an unrelated secret, so a wrong key or an
    altered block is caught by the AES-GCM tag on the wrapped file key."""
    require_pq()
    try:
        mlkem_ct = unb64(block['mlkem_ct'])
        shared = mlkem.MLKEM768PrivateKey.from_seed_bytes(identity['mlkem_seed']).decapsulate(mlkem_ct)
        ephemeral = b''
        if method == PQ_X25519_MLKEM:
            ephemeral = unb64(block['x25519_eph'])
            shared += x25519.X25519PrivateKey.from_private_bytes(identity['x25519_private']).exchange(
                x25519.X25519PublicKey.from_public_bytes(ephemeral))
        wrapping_key = _pq_wrapping_key(method, shared, mlkem_ct, ephemeral, identity['fingerprint'])
        return AESGCM(wrapping_key).decrypt(unb64(block['nonce']), unb64(block['wrapped_key']),
                                            PQ_WRAP_LABEL)
    except (InvalidTag, ValueError, TypeError, KeyError) as ex:
        raise CipherShareError('Could not unlock the file key. Wrong private key or modified package; '
                               'no output saved.') from ex


def create_header(method, filename, data):
    # Only file basename is exposed; users should avoid sensitive filenames.
    name = Path(filename).name
    name = name[:120] or 'recovered.txt'
    if method in PQ_METHODS:
        notes = ('ML-KEM-768 + X25519 key encapsulation with AES-256-GCM'
                 if method == PQ_X25519_MLKEM else 'ML-KEM-768 key encapsulation with AES-256-GCM')
    elif method == AES:
        notes = 'AES-256-GCM authenticated encryption'
    else:
        notes = 'Educational classical encryption'
    return {
        'version': VERSION, 'algorithm': method,
        'encoding': 'binary' if method in PQ_METHODS else 'utf-8',
        'original_name': name, 'original_bytes': len(data),
        'created_utc': datetime.now(timezone.utc).isoformat(timespec='seconds'),
        'notes': notes,
    }


def auth_material(header, cipher_bytes, plaintext_tag):
    head = canonical(header)
    return (b'CIPHERSHARE-HMAC-v1\x00' + len(head).to_bytes(4, 'big') + head
            + len(cipher_bytes).to_bytes(8, 'big') + cipher_bytes + plaintext_tag)


def make_package(data: bytes, method: str, filename='message.txt', *, shift=3,
                 vigenere_key='SECURE', transposition_key='CIPHER',
                 hmac_key='', aes_key='', recipient_key=None):
    if not isinstance(data, bytes):
        raise CipherShareError('Input must be file bytes.')
    if len(data) > MAX_FILE_BYTES:
        raise CipherShareError('File exceeds 8 MiB limit for the educational application.')
    if method not in METHODS:
        raise CipherShareError('Unsupported encryption method.')
    text = None
    if method not in PQ_METHODS:   # post-quantum packages carry any bytes
        try:
            text = data.decode('utf-8')
        except UnicodeDecodeError as ex:
            raise CipherShareError('File must contain valid UTF-8 text.') from ex
    total_start = perf_counter_ns()
    header = create_header(method, filename, data)
    metrics = {'caesar_ms': 0.0, 'vigenere_ms': 0.0, 'transposition_ms': 0.0,
               'cipher_ms': 0.0, 'auth_ms': 0.0, 'total_ms': 0.0}
    if method in PQ_METHODS:
        if not isinstance(recipient_key, dict):
            raise CipherShareError('Choose the recipient public key file (.cspub) first.')
        try:   # never trust a stored fingerprint: recompute it from the key bytes
            recipient = checked_public_key(recipient_key['mlkem768'], recipient_key['x25519'])
        except (KeyError, TypeError) as ex:
            raise CipherShareError('This is not a valid CipherShare public key.') from ex
        header['version'] = 3
        header['recipient_key'] = recipient['fingerprint']
        file_key = AESGCM.generate_key(bit_length=256)   # fresh for every package
        wrap_start = perf_counter_ns()
        header['kem'] = pq_seal_file_key(method, recipient, file_key)
        metrics['key_wrap_ms'] = elapsed_ms(wrap_start)
        nonce = secrets.token_bytes(12)
        start = perf_counter_ns()
        # The whole header, including the locked file key, is authenticated with the file.
        cipher_and_tag = AESGCM(file_key).encrypt(nonce, data, canonical(header))
        metrics['cipher_ms'] = elapsed_ms(start)
        cipher_bytes, tag = cipher_and_tag[:-16], cipher_and_tag[-16:]
        package = {'magic': MAGIC, 'header': header, 'ciphertext': b64(cipher_bytes),
                   'nonce': b64(nonce), 'tag': b64(tag)}
    elif method == AES:
        key = aes_key_from_b64(aes_key)
        nonce = secrets.token_bytes(12)
        start = perf_counter_ns()
        cipher_and_tag = AESGCM(key).encrypt(nonce, data, canonical(header))
        metrics['cipher_ms'] = elapsed_ms(start)
        cipher_bytes, tag = cipher_and_tag[:-16], cipher_and_tag[-16:]
        package = {'magic': MAGIC, 'header': header, 'ciphertext': b64(cipher_bytes),
                   'nonce': b64(nonce), 'tag': b64(tag)}
        metrics['auth_ms'] = 0.0  # GCM authentication is included in cipher_ms.
    else:
        key = auth_key_from_hex(hmac_key)
        # Validate keys explicitly for the selected cipher.
        if method in (HYBRID, CAESAR):
            shift = validate_shift(shift)
        if method in (HYBRID, VIGENERE):
            vigenere_key = validate_keyword(vigenere_key)
        if method == HYBRID:
            transposition_key = validate_keyword(transposition_key)
        # Version 2 leaves the original Caesar/Vigenère/Transposition stages
        # unchanged. Only the sender-selected settings are sealed, so the
        # recipient needs the 32-byte HMAC secret, not the three settings.
        header['version'] = 2
        wrap_start = perf_counter_ns()
        header['wrapped_keys'] = wrap_classical_settings(
            key, method, shift, vigenere_key, transposition_key)
        metrics['key_wrap_ms'] = elapsed_ms(wrap_start)
        start = perf_counter_ns()
        ciphertext, individual = encrypt_classical(text, method, shift, vigenere_key,
                                                    transposition_key)
        metrics.update(individual)
        metrics['cipher_ms'] = elapsed_ms(start)
        cipher_bytes = ciphertext.encode('utf-8')
        auth_start = perf_counter_ns()
        plaintext_tag = hmac.new(key, b'CS-PLAINTEXT-v1\x00'+data, hashlib.sha256).digest()
        tag = hmac.new(key, auth_material(header, cipher_bytes, plaintext_tag), hashlib.sha256).digest()
        metrics['auth_ms'] = elapsed_ms(auth_start)
        package = {'magic': MAGIC, 'header': header, 'ciphertext': b64(cipher_bytes),
                   'plaintext_check': b64(plaintext_tag), 'tag': b64(tag)}
    metrics['total_ms'] = elapsed_ms(total_start)
    return package, metrics


def parse_package(source):
    try:
        if isinstance(source, bytes):
            if len(source) > MAX_PACKAGE_BYTES:
                raise CipherShareError('Package exceeds size limit.')
            source = json.loads(source.decode('utf-8'))
        if not isinstance(source, dict):
            raise CipherShareError('Invalid package structure.')
        header = source['header']
        if source.get('magic') != MAGIC or not isinstance(header, dict):
            raise CipherShareError('This is not a CipherShare package.')
        if type(header.get('version')) is not int or header['version'] not in (1, 2, 3):
            raise CipherShareError('Unsupported package version.')
        if header['version'] == 2 and header.get('algorithm') == AES:
            raise CipherShareError('Unsupported AES package version.')
        if header.get('algorithm') not in METHODS:
            raise CipherShareError('Invalid package algorithm or text encoding.')
        post_quantum = header['algorithm'] in PQ_METHODS
        # Version 3 and the post-quantum modes always go together.
        if (header['version'] == 3) != post_quantum:
            raise CipherShareError('Package version does not match its algorithm.')
        if header.get('encoding') != ('binary' if post_quantum else 'utf-8'):
            raise CipherShareError('Invalid package algorithm or text encoding.')
        if not isinstance(header.get('original_bytes'), int) or not 0 <= header['original_bytes'] <= MAX_FILE_BYTES:
            raise CipherShareError('Invalid original file size in package.')
        if not isinstance(header.get('original_name'), str) or len(header['original_name']) > 120:
            raise CipherShareError('Invalid original filename.')
        if len(unb64(source['ciphertext'])) > MAX_FILE_BYTES*4:
            raise CipherShareError('Ciphertext exceeds limit.')
        unb64(source['tag'])
        if not post_quantum and ('kem' in header or 'recipient_key' in header):
            raise CipherShareError('Only post-quantum packages may contain a key-encapsulation block.')
        if header['algorithm'] in MODERN_METHODS:
            if len(unb64(source['nonce'])) != 12 or len(unb64(source['tag'])) != 16:
                raise CipherShareError('Invalid AES-GCM nonce or tag.')
            if post_quantum:
                block = header.get('kem')
                expected = {'mlkem_ct': MLKEM_CIPHERTEXT_BYTES, 'nonce': 12, 'wrapped_key': 48}
                if header['algorithm'] == PQ_X25519_MLKEM:
                    expected['x25519_eph'] = X25519_BYTES
                if not isinstance(block, dict) or set(block) != set(expected):
                    raise CipherShareError('Missing or malformed key-encapsulation block.')
                if any(len(unb64(block[name])) != size for name, size in expected.items()):
                    raise CipherShareError('Invalid key-encapsulation parameters.')
                recipient = header.get('recipient_key')
                if not isinstance(recipient, str) or not re.fullmatch(r'[0-9a-f]{64}', recipient):
                    raise CipherShareError('Invalid recipient key fingerprint.')
        else:
            if len(unb64(source['plaintext_check'])) != 32 or len(unb64(source['tag'])) != 32:
                raise CipherShareError('Invalid HMAC tag fields.')
            if header['version'] == 2:
                sealed = header.get('wrapped_keys')
                if not isinstance(sealed, dict) or set(sealed) != {'salt','nonce','data'}:
                    raise CipherShareError('Missing or malformed encrypted key bundle.')
                if (len(unb64(sealed['salt'])) != 16 or
                        len(unb64(sealed['nonce'])) != 12 or
                        not 16 <= len(unb64(sealed['data'])) <= 512):
                    raise CipherShareError('Invalid encrypted key-bundle parameters.')
            elif 'wrapped_keys' in header:
                raise CipherShareError('Legacy package must not contain a key bundle.')
        # Do not accept header floats, deep JSON trees, or huge metadata strings.
        if len(canonical(header)) > 4096:
            raise CipherShareError('Header exceeds size limit.')
        return source
    except CipherShareError:
        raise  # keep the specific message (CipherShareError is itself a ValueError)
    except (KeyError, TypeError, ValueError, OverflowError, RecursionError) as ex:
        # ValueError also covers bad UTF-8, bad JSON and NaN/Infinity in the header;
        # RecursionError covers absurdly deep JSON nesting.
        raise CipherShareError('Invalid, damaged, or incomplete CipherShare package.') from ex


def get_package_method(package):
    return parse_package(package)['header']['algorithm']


def get_ciphertext(package):
    package = parse_package(package)
    method = package['header']['algorithm']
    if method in MODERN_METHODS:
        raise CipherShareError('AES-GCM uses binary ciphertext; classical frequency attacks are not applicable.')
    try:
        return unb64(package['ciphertext']).decode('utf-8')
    except UnicodeDecodeError as ex:
        raise CipherShareError('Ciphertext is not valid UTF-8.') from ex


def pq_file_key(package, private_key) -> bytes:
    """File key of a parsed version-3 package, recovered with the receiver's private key."""
    header = package['header']
    if not isinstance(private_key, dict) or 'mlkem_seed' not in private_key:
        raise CipherShareError('Choose your private key file (.cskey) and enter its passphrase.')
    if private_key.get('fingerprint') != header['recipient_key']:
        raise CipherShareError(
            'This package was encrypted for a different key pair.\n'
            f'Package recipient: {format_fingerprint(header["recipient_key"], " / ")}\n'
            f'Your key:          {format_fingerprint(str(private_key.get("fingerprint", "")), " / ")}')
    return pq_open_file_key(header['algorithm'], private_key, header['kem'])


def decrypt_package(package, *, shift=3, vigenere_key='SECURE',
                    transposition_key='CIPHER', hmac_key='', aes_key='', private_key=None):
    package = parse_package(package)
    method = package['header']['algorithm']
    ciphertext = unb64(package['ciphertext'])
    result = {'cipher_ms': 0.0, 'auth_ms': 0.0, 'total_ms': 0.0}
    start_total = perf_counter_ns()
    if method in PQ_METHODS:
        unlock_start = perf_counter_ns()
        file_key = pq_file_key(package, private_key)
        result['key_unlock_ms'] = elapsed_ms(unlock_start)
        start = perf_counter_ns()
        try:
            data = AESGCM(file_key).decrypt(unb64(package['nonce']),
                                            ciphertext + unb64(package['tag']),
                                            canonical(package['header']))
        except (InvalidTag, ValueError) as ex:
            raise CipherShareError('AES-GCM authentication failed. The package was modified; no output saved.') from ex
        result['cipher_ms'] = elapsed_ms(start)
    elif method == AES:
        key = aes_key_from_b64(aes_key)
        start = perf_counter_ns()
        try:
            data = AESGCM(key).decrypt(unb64(package['nonce']),
                                       ciphertext+unb64(package['tag']),
                                       canonical(package['header']))
        except (InvalidTag, ValueError) as ex:
            raise CipherShareError('AES-GCM authentication failed. Wrong key or modified package; no output saved.') from ex
        result['cipher_ms'] = elapsed_ms(start)
        # AES-GCM's authentication check is included in decrypt time.
    else:
        key = auth_key_from_hex(hmac_key)
        start = perf_counter_ns()
        plain_tag = unb64(package['plaintext_check'])
        expected = hmac.new(key, auth_material(package['header'], ciphertext, plain_tag), hashlib.sha256).digest()
        result['auth_ms'] = elapsed_ms(start)
        if not hmac.compare_digest(expected, unb64(package['tag'])):
            raise CipherShareError('HMAC verification failed. Wrong authentication key or modified package; no output saved.')
        if package['header']['version'] == 2:
            # Restore EXACTLY the parameters the sender chose while encrypting.
            # The receiver never enters these three settings for new packages.
            unwrap_start = perf_counter_ns()
            shift, vigenere_key, transposition_key = unwrap_classical_settings(key, package)
            result['key_unlock_ms'] = elapsed_ms(unwrap_start)
        try:
            text = ciphertext.decode('utf-8')
        except UnicodeDecodeError as ex:
            raise CipherShareError('Authenticated ciphertext is not UTF-8.') from ex
        start = perf_counter_ns()
        text, stage_times = decrypt_classical(text, method, shift, vigenere_key,
                                              transposition_key)
        result.update(stage_times)
        result['cipher_ms'] = elapsed_ms(start)
        data = text.encode('utf-8')
        plain_expected = hmac.new(key, b'CS-PLAINTEXT-v1\x00'+data, hashlib.sha256).digest()
        if not hmac.compare_digest(plain_tag, plain_expected):
            raise CipherShareError('Cipher keys did not recover the original file. No output saved.')
    if len(data) != package['header']['original_bytes']:
        raise CipherShareError('Recovered size mismatch; no output saved.')
    if package['header']['encoding'] == 'utf-8':
        try:
            data.decode('utf-8')
        except UnicodeDecodeError as ex:
            raise CipherShareError('Recovered file is not valid UTF-8.') from ex
    result['total_ms'] = elapsed_ms(start_total)
    return data, result


def read_any_file(path: str):
    """Any file type, for the post-quantum modes."""
    path = Path(path)
    if path.stat().st_size > MAX_FILE_BYTES:
        raise CipherShareError('File exceeds 8 MiB limit.')
    return path.read_bytes()


def read_text_file(path: str):
    data = read_any_file(path)
    try:
        data.decode('utf-8')
    except UnicodeDecodeError as ex:
        raise CipherShareError('The selected file is not valid UTF-8 text.') from ex
    return data


def load_package(path: str):
    path = Path(path)
    if path.stat().st_size > MAX_PACKAGE_BYTES:
        raise CipherShareError('Package exceeds 20 MiB limit.')
    return parse_package(path.read_bytes())


def write_new(path: str, data: bytes):
    # Exclusive creation prevents silent overwrites and TOCTOU overwrite races.
    with open(path, 'xb') as file:
        file.write(data)


def save_package(path: str, package):
    write_new(path, json.dumps(package, ensure_ascii=False, indent=2).encode('utf-8'))


def save_key_file(path: str, document):
    """Write a .cspub or .cskey document; like packages, never over an existing file."""
    write_new(path, json.dumps(document, ensure_ascii=False, indent=2).encode('utf-8'))


def make_tampered_copy(package, field='ciphertext'):
    clone = json.loads(json.dumps(parse_package(package)))
    if field == 'header':
        clone['header']['original_name'] = 'tampered_' + clone['header']['original_name'][:100]
    elif field == 'kem':
        # One flipped bit in the ML-KEM ciphertext: decapsulation then yields an
        # unrelated secret, so the file key can no longer be unlocked.
        if clone['header']['algorithm'] not in PQ_METHODS:
            raise CipherShareError('Only post-quantum packages have a key-encapsulation block to alter.')
        data = bytearray(unb64(clone['header']['kem']['mlkem_ct']))
        data[0] ^= 0x01
        clone['header']['kem']['mlkem_ct'] = b64(bytes(data))
    elif field in ('ciphertext', 'tag'):
        original = unb64(clone[field]); data = bytearray(original)
        if not data:
            data = bytearray(b'X')
        else:
            data[0] ^= 0x01
        clone[field] = b64(bytes(data))
    else:
        raise CipherShareError('Unknown tampering test.')
    return clone


def ciphertext_sha256(package):
    return hashlib.sha256(unb64(parse_package(package)['ciphertext'])).hexdigest()


def verify_only(package, *, hmac_key='', aes_key='', private_key=None):
    """Authenticate a package without writing recovered plaintext.
    For AES-GCM, the AEAD must decrypt internally in order to verify the tag.
    """
    package = parse_package(package)
    method = package['header']['algorithm']
    ciphertext = unb64(package['ciphertext'])
    start = perf_counter_ns()
    if method in MODERN_METHODS:
        key = (pq_file_key(package, private_key) if method in PQ_METHODS
               else aes_key_from_b64(aes_key))
        try:
            AESGCM(key).decrypt(unb64(package['nonce']), ciphertext + unb64(package['tag']),
                               canonical(package['header']))
        except (InvalidTag, ValueError) as ex:
            raise CipherShareError('AES-GCM authentication failed.') from ex
    else:
        key = auth_key_from_hex(hmac_key)
        pt = unb64(package['plaintext_check'])
        expected = hmac.new(key, auth_material(package['header'], ciphertext, pt), hashlib.sha256).digest()
        if not hmac.compare_digest(expected, unb64(package['tag'])):
            raise CipherShareError('HMAC verification failed.')
    return elapsed_ms(start)


# ============================================================================
# CRYPTANALYSIS & BENCHMARKING
# ============================================================================
from collections import Counter
import csv
from datetime import datetime, timezone
import hashlib
import itertools
import math
from pathlib import Path
import statistics
import threading
from time import perf_counter, perf_counter_ns


ENGLISH = [.082, .015, .028, .043, .127, .022, .020, .061, .070, .0015,
           .0077, .040, .024, .067, .075, .019, .00095, .060, .063, .091,
           .028, .0098, .024, .0015, .020, .00074]
LETTERS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'
COMMON_WORDS = [' THE ', ' AND ', ' OF ', ' TO ', ' IN ', ' THAT ', ' IS ', ' FOR ',
                ' WITH ', ' ON ', ' THIS ', ' YOU ', ' FROM ', ' HAVE ', ' ARE ']
REPORT_FIELDS = ['timestamp_utc','action','algorithm','file_bytes','cipher_ms',
                 'auth_ms','total_ms','attempts','budget_seconds','outcome','details']


def ascii_letters(text):
    return ''.join(c.upper() for c in text if ('A' <= c <= 'Z') or ('a' <= c <= 'z'))


def letter_distribution(text):
    counts = Counter(ascii_letters(text))
    total = sum(counts.values())
    return {c: {'count': counts.get(c, 0), 'percent': (100*counts.get(c, 0)/total if total else 0)}
            for c in LETTERS}


def shannon_entropy_bytes(data: bytes):
    if not data:
        return 0.0
    counts = Counter(data)
    return -sum((c/len(data)) * math.log2(c/len(data)) for c in counts.values())


def index_of_coincidence(text):
    counts = Counter(ascii_letters(text))
    n = sum(counts.values())
    return sum(c*(c-1) for c in counts.values())/(n*(n-1)) if n > 1 else 0.0


def chi_squared(letters):
    n = len(letters)
    if n == 0:
        return float('inf')
    counts = Counter(letters)
    return sum((counts.get(c, 0)-n*p)**2/(n*p) for c,p in zip(LETTERS, ENGLISH))


def quality_score(text, chi=None):
    """Lower is better, heuristic. Never treat a candidate as verified without known baseline.

    ``chi`` lets a caller supply its own chi-squared figure (the Vigenère attack
    passes the per-column sum); by default the whole text is measured.
    """
    letters = ascii_letters(text[:12000])
    if not letters:
        return float('inf')
    sample = text[:12000].upper()
    density = sum(sample.count(w) for w in COMMON_WORDS)
    quad = sum(sample.count(w) for w in ('TION','THER','THAT','WITH','MENT','HERE','OULD','IGHT','ATIO','EVER'))
    if chi is None:
        chi = chi_squared(letters)
    return chi + 14 * abs(index_of_coincidence(letters)-.066) - 5*density/max(1,len(letters)/100) - .8*quad/max(1,len(letters)/100)


def caesar_candidates(text):
    options = []
    for shift in range(26):
        plain = caesar_transform(text, shift, decrypt=True)
        options.append({'key': str(shift), 'plain': plain,
                        'score': quality_score(plain)})
    return sorted(options, key=lambda x:x['score'])


def estimate_key_lengths(text, maximum=12):
    letters = ascii_letters(text)
    if len(letters) < 15:
        raise CipherShareError('At least 15 English letters are required for meaningful Vigenère analysis.')
    upper = min(maximum, max(1, len(letters)//8))
    lengths = []
    for k in range(1, upper+1):
        groups = [letters[i::k] for i in range(k)]
        average_ioc = statistics.mean(index_of_coincidence(group) for group in groups)
        lengths.append((k, average_ioc))
    # show longer exact-key multiples as well. Only an IoC BELOW the English value
    # counts against a length: columns at the true length (and its multiples) often
    # score above .066, and treating that as "far from English" ranked a wrong,
    # shorter length first.
    return sorted(lengths, key=lambda x:(max(0.0, .066-x[1])+x[0]*.0007))


def estimated_vigenere_keys(text, key_len):
    """Yield (key, column_chi): candidate keys of this length with the summed
    chi-squared of their columns, i.e. the same evidence that chose each letter."""
    letters = ascii_letters(text)
    per_position = []
    for pos in range(key_len):
        group = letters[pos::key_len]
        candidates = []
        for shift in range(26):
            dec = caesar_transform(group, shift, decrypt=True)
            candidates.append((chi_squared(dec), shift))
        candidates.sort()
        per_position.append(candidates[:2])
    best = [c[0] for c in per_position]
    options = [best]
    # Change one position to its second-best candidate (bounded alternative search).
    for i in range(len(best)):
        alternative = best[:]
        alternative[i] = per_position[i][1]
        options.append(alternative)
    seen = set()
    for option in options:
        key = ''.join(LETTERS[shift] for _, shift in option)
        if key not in seen:
            seen.add(key)
            yield key, sum(chi for chi, _ in option)


def vigenere_candidates(text, maximum=12, limit_seconds=6, stop_event=None):
    start = perf_counter()
    if len(ascii_letters(text)) < 15:
        raise CipherShareError('Vigenère attack requires at least 15 English letters.')
    sample = text[:30000]
    lengths = estimate_key_lengths(sample, maximum)
    answers = []
    for key_len, ioc in lengths:
        if stop_event and stop_event.is_set():
            break
        if perf_counter()-start > limit_seconds:
            break
        for key, column_chi in estimated_vigenere_keys(sample, key_len):
            candidate = vigenere_transform(sample, key, decrypt=True)
            # Rank on the per-column chi-squared. Chi-squared of the whole text only
            # sees the pooled letter counts, so a key with one wrong letter could
            # beat the true key and push it out of the reported candidates.
            score = quality_score(candidate, chi=column_chi) + key_len * .09
            answers.append({'key': key, 'score': score, 'ioc': ioc})
    answers.sort(key=lambda x:x['score'])
    candidates = []
    for candidate in answers[:10]:
        candidates.append({**candidate, 'plain': vigenere_transform(text, candidate['key'], decrypt=True)})
    return candidates, len(answers), lengths


def attack(ciphertext: str, method: str, *, baseline: str | None=None,
           transpose_candidates=None, max_key_len=12, budget_seconds=6,
           stop_event=None):
    if not isinstance(ciphertext, str):
        raise CipherShareError('Attack input must be text.')
    if method not in (CAESAR, VIGENERE, HYBRID):
        raise CipherShareError('Only Caesar, Vigenère and bounded Hybrid attacks are supported.')
    start = perf_counter()
    budget_seconds = max(1, min(float(budget_seconds), 45))
    summary = {'method': method, 'status': 'candidate only', 'attempts':0,
               'seconds': 0, 'candidates':[], 'key_lengths':[], 'budget_seconds':budget_seconds}
    if method == CAESAR:
        found = caesar_candidates(ciphertext)
        summary['attempts'] = 26
        summary['candidates'] = found[:8]
    elif method == VIGENERE:
        found, tries, lengths = vigenere_candidates(ciphertext,
                          maximum=max_key_len, limit_seconds=budget_seconds, stop_event=stop_event)
        summary['attempts'] = tries
        summary['key_lengths'] = lengths
        summary['candidates'] = found
    else:
        # Transposition keyword is NOT stored in a package; only test explicitly
        # user-authorized guessed/known keys. Classical Caesar+Vigenère collapses
        # to a single effective Vigenère key.
        candidates = []
        all_keys = []
        for key in (transpose_candidates or []):
            try:
                key = validate_keyword(key, 'Attack transposition candidate')
            except CipherShareError:
                continue
            if key not in all_keys:
                all_keys.append(key)
        if not all_keys:
            raise CipherShareError('Hybrid attack needs at least one candidate transposition keyword.')
        max_candidates = 15
        for key in all_keys[:max_candidates]:
            if (stop_event and stop_event.is_set()) or perf_counter()-start > budget_seconds:
                break
            intermediate = columnar_decrypt(ciphertext, key)
            remain = max(.25, budget_seconds-(perf_counter()-start))
            try:
                found, tries, lengths = vigenere_candidates(intermediate,
                             maximum=max_key_len, limit_seconds=remain, stop_event=stop_event)
            except CipherShareError:
                continue
            summary['attempts'] += tries
            summary['key_lengths'] = lengths
            for candidate in found[:4]:
                candidates.append({'key': f'Transposition={key} | effective Vigenère={candidate["key"]}',
                                   'plain': candidate['plain'], 'score': candidate['score'],
                                   'ioc': candidate.get('ioc', 0)})
        summary['candidates'] = sorted(candidates, key=lambda c:c['score'])[:10]
    summary['seconds'] = perf_counter()-start
    if baseline is not None:
        # Only ground truth (not language scoring) establishes actual recovery.
        matches = [c for c in summary['candidates'] if c['plain'] == baseline]
        summary['exact_plaintext'] = bool(matches)
        summary['status'] = 'exact plaintext recovered' if matches else 'not recovered within budget'
    elif summary['candidates']:
        summary['status'] = 'unverified candidate'
    else:
        summary['status'] = 'cancelled/timeout/no candidates'
    summary['timed_out'] = summary['seconds'] >= budget_seconds
    summary['cancelled'] = bool(stop_event and stop_event.is_set())
    return summary


def run_benchmark(data: bytes, repeat=10, progress=None, cancel_event=None):
    if not 1 <= repeat <= 50:
        raise CipherShareError('Benchmark repetitions must be 1–50.')
    classical = new_classical_keys()
    aes_key = new_aes_key()
    source = data.decode('utf-8')
    # The post-quantum modes join the comparison whenever this install has ML-KEM.
    # They use a throwaway key pair that never leaves memory.
    methods = (HYBRID, AES) + (PQ_METHODS if PQ_SUPPORTED else ())
    identity = generate_identity('Benchmark') if PQ_SUPPORTED else None
    results = {}
    total_count = repeat*len(methods)
    current = 0
    for method in methods:
        encrypt_times=[]; decrypt_times=[]; auth_times=[]; sizes=[]; stage_times=[]
        wrap_times=[]; unlock_times=[]
        last_package = None
        observations=[]
        for i in range(repeat):
            if cancel_event and cancel_event.is_set():
                raise CipherShareError('Benchmark cancelled.')
            package, e = make_package(data, method, 'benchmark.txt',
                shift=classical['shift'],vigenere_key=classical['vigenere'],
                transposition_key=classical['transposition'],hmac_key=classical['hmac'],aes_key=aes_key,
                recipient_key=identity)
            recovered, d = decrypt_package(package,
                shift=classical['shift'],vigenere_key=classical['vigenere'],
                transposition_key=classical['transposition'],hmac_key=classical['hmac'],aes_key=aes_key,
                private_key=identity)
            if recovered != data:
                raise CipherShareError('Benchmark self-test failed: recovered bytes differ.')
            encrypt_times.append(e['cipher_ms'])
            decrypt_times.append(d['cipher_ms'])
            auth_times.append(e['auth_ms'] + d['auth_ms'])
            wrap_times.append(e.get('key_wrap_ms', 0.0))
            unlock_times.append(d.get('key_unlock_ms', 0.0))
            sizes.append(len(__import__('json').dumps(package, ensure_ascii=False).encode('utf-8')))
            stage_times.append(e)
            last_package = package
            observations.append({'encrypt_ms':e['cipher_ms'], 'decrypt_ms':d['cipher_ms'],
                                 'hmac_generate_ms':e['auth_ms'], 'hmac_verify_ms':d['auth_ms'],
                                 'key_wrap_ms':wrap_times[-1], 'key_unlock_ms':unlock_times[-1],
                                 'package_bytes':sizes[-1]})
            current+=1
            if progress:
                progress(current,total_count)
        cipher_bytes = __import__('base64').b64decode(last_package['ciphertext'])
        results[method]={
            'repeat': repeat, 'observations':observations,
            'encrypt_median_ms':statistics.median(encrypt_times),
            'encrypt_min_ms':min(encrypt_times),'encrypt_max_ms':max(encrypt_times),
            'decrypt_median_ms':statistics.median(decrypt_times),
            'decrypt_min_ms':min(decrypt_times),'decrypt_max_ms':max(decrypt_times),
            'authentication_median_ms':statistics.median(auth_times),
            # Protecting / recovering the key material: sealed classical settings,
            # or ML-KEM (+ X25519) encapsulation for the post-quantum modes.
            'key_wrap_median_ms':statistics.median(wrap_times),
            'key_unlock_median_ms':statistics.median(unlock_times),
            'package_bytes':statistics.median(sizes),
            'ciphertext_entropy':shannon_entropy_bytes(cipher_bytes),
            'source_entropy':shannon_entropy_bytes(data),
            'freq':letter_distribution(cipher_bytes.decode('utf-8')) if method==HYBRID else None,
            'input_freq':letter_distribution(source),
            'individual':{k:statistics.median(e[k] for e in stage_times)
                          for k in ('caesar_ms','vigenere_ms','transposition_ms')},
        }
    return results


def protect_csv_cell(value):
    text = str(value)
    if text and text[0] in ('=', '+', '-', '@', '\t', '\r', '\n'):
        return "'" + text
    return text


def write_csv(path, records):
    with open(path, 'x', encoding='utf-8-sig', newline='') as f:
        w=csv.DictWriter(f, fieldnames=REPORT_FIELDS, extrasaction='ignore')
        w.writeheader()
        for record in records:
            w.writerow({k:protect_csv_cell(record.get(k,'')) for k in REPORT_FIELDS})


def log_entry(action, algorithm, file_bytes, metrics=None, outcome='success',
              details='', attempts='', budget_seconds=''):
    metrics=metrics or {}
    return {'timestamp_utc':datetime.now(timezone.utc).isoformat(timespec='seconds'),
            'action':action,'algorithm':algorithm,'file_bytes':file_bytes,
            'cipher_ms':round(metrics.get('cipher_ms',0),5),
            'auth_ms':round(metrics.get('auth_ms',0),5),
            'total_ms':round(metrics.get('total_ms',0),5),
            'outcome':outcome,'details':details, 'attempts':attempts,
            'budget_seconds':budget_seconds}


# ============================================================================
# GRAPHICAL USER INTERFACE
# ============================================================================
import hashlib
import json
import os
import queue
from pathlib import Path
import re
import subprocess
import sys
import threading
from time import perf_counter_ns
from tkinter import Tk, Frame, Canvas, StringVar, IntVar, Text, END, filedialog, messagebox, ttk
from tkinter.scrolledtext import ScrolledText
import webbrowser

from matplotlib.figure import Figure
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg


BG = '#0B1020'; PANEL = '#131D30'; PANEL2 = '#1A2940'; FG = '#EBF1FA'
MUTED = '#9DAAC0'; ACCENT = '#5C9DFF'; SUCCESS = '#44D7A8'; WARNING = '#FFC46C'
RED = '#FF7A89'; BORDER = '#2A3B57'
FONT = 'Segoe UI' if sys.platform.startswith('win') else 'DejaVu Sans'


# ---------------------------------------------------------------------------
# WHATSAPP CLICK-TO-CHAT (NO API, NO BROWSER AUTOMATION)
# Nothing is uploaded or sent by this program.
# ---------------------------------------------------------------------------

def normalize_whatsapp_number(value: str) -> str:
    number = re.sub(r'[\s()+-]', '', str(value).strip())
    if not re.fullmatch(r'[1-9][0-9]{7,14}', number):
        raise CipherShareError('Enter a WhatsApp number with country code, e.g. +923001234567.')
    return number


def whatsapp_chat_url(value: str) -> str:
    """Official click-to-chat link. Does not transmit a file or a message."""
    return 'https://wa.me/' + normalize_whatsapp_number(value)


def prepare_whatsapp_attachment(package_path: str) -> Path:
    """Create a byte-identical .cshare.txt document for MANUAL attachment.

    This makes the encrypted document easy to select in WhatsApp as a text file.
    Never overwrites an unrelated existing file and never uploads anything.
    """
    source = Path(package_path).resolve()
    if not source.is_file() or source.suffix.lower() != '.cshare':
        raise CipherShareError('Create a valid .cshare package before sharing.')
    original = source.read_bytes()
    for i in range(1000):
        target = source.with_name(source.stem + ('' if i == 0 else f'_{i}') + '.cshare.txt')
        if target.is_file() and target.read_bytes() == original:
            return target
        try:
            with target.open('xb') as dest:
                dest.write(original)
            return target
        except FileExistsError:
            continue
    raise CipherShareError('Cannot create a unique WhatsApp attachment copy.')


def safe_name(name):
    name = Path(name).name
    if not name or name in ('.', '..'):
        return 'recovered.txt'
    return re.sub(r'[\\/:*?"<>|\x00-\x1f]', '_', name)


def unlock_private_key(path, passphrase):
    if not path:
        raise CipherShareError('Choose your private key file (.cskey) on the Receive & Decrypt page.')
    return load_private_key(path, passphrase)


# Column heading in the benchmark table, and axis label in its chart.
BENCH_LABELS = {HYBRID: ('HYBRID', 'Classical Hybrid'), AES: ('AES-256-GCM', 'AES-256-GCM'),
                PQ_MLKEM: ('ML-KEM-768', 'ML-KEM-768\n+ AES-GCM'),
                PQ_X25519_MLKEM: ('X25519+ML-KEM', 'X25519 + ML-KEM-768\n+ AES-GCM')}


# ---------------------------------------------------------------------------
# WINDOWS SHARE WINDOW (file goes straight to WhatsApp's chat picker)
#
# WhatsApp has no way for a desktop program to send a file from a personal
# account: its click-to-chat links cannot carry attachments, and the WhatsApp
# Business Cloud API sends from a registered business number, not from the
# user's own chats. What Windows does offer is its share window. WhatsApp for
# Windows registers there as a target for any file type, so the user picks
# WhatsApp, picks the chat and presses Send, with the file already attached.
#
# This uses the documented WinRT share contract (DataTransferManager) through
# ctypes, so no extra package is needed. CipherShare only OFFERS the file; the
# user still chooses the app and the chat, and nothing is sent automatically.
# ---------------------------------------------------------------------------
import atexit
import ctypes
import shutil
import tempfile
import time
import uuid

SHARE_FOLDERS = []   # temporary folders made in this session for the copies offered for sharing
SHARE_FOLDER_PREFIX = 'CipherShare-share-'
SHARE_KEEP_SECONDS = 600


@atexit.register
def remove_old_share_folders():
    """Delete share copies once the receiving app has had time to read them.

    A copy made moments before the program closes is left in place, because
    WhatsApp may still be reading it; it is removed the next time the program
    starts or exits. The copies are encrypted packages and public keys, so
    nothing secret waits in the temporary folder.
    """
    cutoff = time.time() - SHARE_KEEP_SECONDS
    try:
        folders = list(Path(tempfile.gettempdir()).glob(SHARE_FOLDER_PREFIX + '*'))
    except OSError:
        return
    for folder in folders:
        try:
            if folder.is_dir() and folder.stat().st_mtime < cutoff:
                shutil.rmtree(folder, ignore_errors=True)
        except OSError:
            pass


def share_window_supported():
    return sys.platform == 'win32' and hasattr(ctypes, 'WinDLL')


class _Guid(ctypes.Structure):
    _fields_ = [('data', ctypes.c_ubyte * 16)]

    @classmethod
    def of(cls, text):
        return cls.from_buffer_copy(uuid.UUID(text).bytes_le)


class WindowsShareWindow:
    """The Windows share window for one top-level window.

    Interfaces are called by their position in the COM method table; the
    positions come from the Windows SDK and are fixed for each interface.
    Every failure is raised as OSError so the caller can fall back.
    """
    IID_ASYNC_INFO = '{00000036-0000-0000-C000-000000000046}'
    IID_FOLDER_STATICS = '{08F327FF-85D5-48B9-AEE9-28511E339F9F}'      # IStorageFolderStatics
    IID_ITEM_ITERABLE = '{BB8B8418-65D1-544B-B083-6D172F568C73}'       # IIterable<IStorageItem>
    IID_MANAGER_INTEROP = '{3A3DCD6C-3EAB-43DC-BCDE-45671CE800C8}'     # IDataTransferManagerInterop
    IID_MANAGER = '{A5CAEE9B-8708-49D1-8D36-67D25A8DA00C}'             # IDataTransferManager
    HANDLER_IIDS = ('{00000000-0000-0000-C000-000000000046}',          # IUnknown
                    '{EC6F9CC8-46D0-5E0E-B4D2-7D7773AE37A0}',          # DataRequested handler
                    '{94EA2B94-E9CC-49E0-C0FF-EE64CA8F5B90}')          # IAgileObject
    E_NOINTERFACE, E_FAIL = -2147467262, -2147467259

    def __init__(self, hwnd):
        self.hwnd = hwnd
        self.items = None            # IIterable<IStorageItem> offered by the next share
        self.title = self.description = None
        self._combase = ctypes.WinDLL('combase')
        self._combase.WindowsCreateString.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32,
                                                      ctypes.POINTER(ctypes.c_void_p)]
        self._combase.WindowsCreateString.restype = ctypes.c_long
        self._combase.WindowsDeleteString.argtypes = [ctypes.c_void_p]
        self._combase.RoGetActivationFactory.argtypes = [ctypes.c_void_p, ctypes.POINTER(_Guid),
                                                         ctypes.POINTER(ctypes.c_void_p)]
        self._combase.RoGetActivationFactory.restype = ctypes.c_long
        ctypes.WinDLL('ole32').CoInitializeEx(None, 2)   # harmless if Tk already did it
        self._interop = self._factory('Windows.ApplicationModel.DataTransfer.DataTransferManager',
                                      self.IID_MANAGER_INTEROP)
        manager = ctypes.c_void_p()
        self._check(self._call(self._interop, 3, ctypes.c_void_p, ctypes.POINTER(_Guid),
                               ctypes.POINTER(ctypes.c_void_p))(
            self._interop, hwnd, ctypes.byref(_Guid.of(self.IID_MANAGER)), ctypes.byref(manager)),
            'find the share manager for this window')
        self._manager = manager
        self._handler = self._make_handler()
        token = ctypes.c_int64()
        self._check(self._call(manager, 6, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int64))(
            manager, self._handler, ctypes.byref(token)), 'register the share handler')

    @staticmethod
    def _call(pointer, index, *argtypes, restype=ctypes.c_long):
        table = ctypes.cast(pointer, ctypes.POINTER(ctypes.POINTER(ctypes.c_void_p))).contents
        return ctypes.WINFUNCTYPE(restype, ctypes.c_void_p, *argtypes)(table[index])

    @staticmethod
    def _check(result, action):
        if result < 0:
            raise OSError(f'Windows could not {action} (error 0x{result & 0xFFFFFFFF:08X}).')

    def _release(self, pointer):
        if pointer:
            self._call(pointer, 2, restype=ctypes.c_ulong)(pointer)

    def _query(self, pointer, iid, action):
        out = ctypes.c_void_p()
        self._check(self._call(pointer, 0, ctypes.POINTER(_Guid), ctypes.POINTER(ctypes.c_void_p))(
            pointer, ctypes.byref(_Guid.of(iid)), ctypes.byref(out)), action)
        return out

    def _string(self, text):
        handle = ctypes.c_void_p()
        self._check(self._combase.WindowsCreateString(text, len(text), ctypes.byref(handle)),
                    'prepare text for sharing')
        return handle

    def _factory(self, name, iid):
        out, handle = ctypes.c_void_p(), self._string(name)
        try:
            self._check(self._combase.RoGetActivationFactory(
                handle, ctypes.byref(_Guid.of(iid)), ctypes.byref(out)), 'start the Windows sharing service')
        finally:
            self._combase.WindowsDeleteString(handle)
        return out

    def _wait(self, operation, action, seconds=10):
        """Result of a WinRT async operation (IAsyncOperation: GetResults is method 8)."""
        info = self._query(operation, self.IID_ASYNC_INFO, action)
        status, deadline = ctypes.c_int(0), time.monotonic() + seconds
        try:
            while True:   # 0 started, 1 completed, 2 cancelled, 3 error
                self._check(self._call(info, 7, ctypes.POINTER(ctypes.c_int))(
                    info, ctypes.byref(status)), action)
                if status.value != 0 or time.monotonic() > deadline:
                    break
                time.sleep(0.01)
        finally:
            self._release(info)
        if status.value != 1:
            self._release(operation)
            raise OSError(f'Windows could not {action}.')
        result = ctypes.c_void_p()
        outcome = self._call(operation, 8, ctypes.POINTER(ctypes.c_void_p))(operation, ctypes.byref(result))
        self._release(operation)
        self._check(outcome, action)
        return result

    def _folder_items(self, folder_path):
        """Everything in a folder as IIterable<IStorageItem>. The share contract
        takes a collection, and a folder listing is the simplest way to get one,
        which is why each shared file sits alone in its own temporary folder."""
        statics = self._factory('Windows.Storage.StorageFolder', self.IID_FOLDER_STATICS)
        handle, operation = self._string(folder_path), ctypes.c_void_p()
        try:
            self._check(self._call(statics, 6, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p))(
                statics, handle, ctypes.byref(operation)), 'open the share folder')
        finally:
            self._combase.WindowsDeleteString(handle)
            self._release(statics)
        folder = self._wait(operation, 'open the share folder')
        operation = ctypes.c_void_p()
        try:   # IStorageFolder.GetItemsAsync() is method 15
            self._check(self._call(folder, 15, ctypes.POINTER(ctypes.c_void_p))(
                folder, ctypes.byref(operation)), 'read the share folder')
        finally:
            self._release(folder)
        view = self._wait(operation, 'read the share folder')
        try:
            return self._query(view, self.IID_ITEM_ITERABLE, 'prepare the file for sharing')
        finally:
            self._release(view)

    def _make_handler(self):
        """A minimal COM object: the DataRequested event handler. Windows calls
        Invoke when the share window opens and wants to know what is being shared."""
        accepted = [bytes(_Guid.of(iid)) for iid in self.HANDLER_IIDS]

        @ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, ctypes.POINTER(_Guid),
                            ctypes.POINTER(ctypes.c_void_p))
        def query_interface(this, iid, out):
            if bytes(iid.contents) in accepted:
                out[0] = this
                return 0
            out[0] = None
            return self.E_NOINTERFACE

        @ctypes.WINFUNCTYPE(ctypes.c_ulong, ctypes.c_void_p)
        def add_ref(this):
            return 2   # lives as long as the application

        @ctypes.WINFUNCTYPE(ctypes.c_ulong, ctypes.c_void_p)
        def release(this):
            return 1

        @ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p)
        def invoke(this, sender, arguments):
            try:
                self._supply(arguments)
                return 0
            except Exception:
                return self.E_FAIL

        table = (ctypes.c_void_p * 4)(*(ctypes.cast(function, ctypes.c_void_p)
                                        for function in (query_interface, add_ref, release, invoke)))
        self._keep = (table, query_interface, add_ref, release, invoke)   # never garbage-collect
        return ctypes.pointer(ctypes.cast(table, ctypes.c_void_p))

    def _supply(self, arguments):
        """Fill the share request: a title, a description and the file."""
        if not self.items:
            raise OSError('nothing to share')
        request, data, properties = ctypes.c_void_p(), ctypes.c_void_p(), ctypes.c_void_p()
        try:
            self._check(self._call(arguments, 6, ctypes.POINTER(ctypes.c_void_p))(
                arguments, ctypes.byref(request)), 'read the share request')            # get_Request
            self._check(self._call(request, 6, ctypes.POINTER(ctypes.c_void_p))(
                request, ctypes.byref(data)), 'read the share request')                 # get_Data
            self._check(self._call(data, 7, ctypes.POINTER(ctypes.c_void_p))(
                data, ctypes.byref(properties)), 'read the share request')              # get_Properties
            self._check(self._call(properties, 7, ctypes.c_void_p)(properties, self.title),
                        'name the shared file')                                         # put_Title
            self._check(self._call(properties, 9, ctypes.c_void_p)(properties, self.description),
                        'describe the shared file')                                     # put_Description
            self._check(self._call(data, 22, ctypes.c_void_p)(data, self.items),
                        'attach the file')                                              # SetStorageItems
        finally:
            for pointer in (properties, data, request):
                self._release(pointer)

    def show(self, folder_path, title, description):
        """Open the share window offering every file in folder_path."""
        items = self._folder_items(folder_path)
        old = (self.items, self.title, self.description)
        self.items, self.title, self.description = items, self._string(title), self._string(description)
        self._release(old[0])
        for handle in old[1:]:
            if handle:
                self._combase.WindowsDeleteString(handle)
        self._check(self._call(self._interop, 4, ctypes.c_void_p)(self._interop, self.hwnd),
                    'open the share window')


class CipherShareApp(Tk):
    def __init__(self):
        super().__init__()
        self.title('CipherShare  |  File Encryption & Cryptanalysis')
        # Fit the window to the screen. A fixed 1270x830 is taller than a 1280x720
        # desktop (e.g. a 1920x1080 laptop at 150 % scaling), which pushed the
        # status bar under the taskbar; the old minimum height did not fit either.
        screen_w, screen_h = self.winfo_screenwidth(), self.winfo_screenheight()
        width, height = min(1270, screen_w - 40), min(830, screen_h - 110)
        self.geometry(f'{width}x{height}+{max(0, (screen_w - width)//2)}'
                      f'+{max(0, (screen_h - height - 80)//2)}')
        self.minsize(min(1020, width), min(680, height))
        self.configure(bg=BG)
        self.style = ttk.Style(self)
        self.style.theme_use('clam')
        self._styles()
        self.records = []
        self.encrypted_path = None
        self.active_page = None
        self.pages = {}
        self.page_canvases = {}
        self._wheel_units = 0.0
        self.last_results = None
        self.current_job = False
        self.work_queue = queue.Queue()
        self.cancel_event = threading.Event()
        self.enc_file = StringVar()
        self.recv_file = StringVar()
        self.compare_file = StringVar()
        self.attack_file = StringVar()
        self.attack_baseline = StringVar()
        self.integrity_file = StringVar()
        self.phone = StringVar()
        keys = new_classical_keys()
        self.enc = {
            'mode':StringVar(value=HYBRID), 'shift':StringVar(value=str(keys['shift'])),
            'vig':StringVar(value=keys['vigenere']), 'trans':StringVar(value=keys['transposition']),
            'hmac':StringVar(value=keys['hmac']), 'aes':StringVar(value=new_aes_key()),
        }
        self.recv = {name:StringVar(value=self.enc[name].get()) for name in
                     ('shift','vig','trans','hmac','aes')}
        # Post-quantum modes: the sender needs the recipient's PUBLIC key file, the
        # receiver needs their own PRIVATE key file and its passphrase.
        self.pq_recipient=StringVar()
        self.recv_private=StringVar()
        self.recv_passphrase=StringVar()
        self.key_owner=StringVar()
        self.key_pass=StringVar()
        self.key_pass2=StringVar()
        self.key_check=StringVar()
        self.my_public_path=None
        self._share_window=None
        remove_old_share_folders()   # copies left by an earlier run
        self.attack_mode=StringVar(value=CAESAR)
        self.trans_candidates=StringVar(value='CIPHER, SECRET')
        self.attack_budget=StringVar(value='6')
        self.attack_length=StringVar(value='12')
        self.bench_repeat=StringVar(value='10')
        self.integrity_target=StringVar(value='ciphertext')
        self._layout()
        self._build_pages()
        self._bind_mouse_wheel()
        self.show('Encrypt & Share')
        self._status('Ready. Classical modes use one shared HMAC secret; AES-GCM uses its own key; '
                     + ('post-quantum modes use the recipient\'s public key file, so no secret is sent.'
                        if PQ_SUPPORTED else
                        'post-quantum modes are unavailable on this install (see Key Pairs).'))
        self.after(75,self._poll_queue)

    def _styles(self):
        s=self.style
        s.configure('.', font=(FONT, 10), background=BG, foreground=FG)
        s.configure('TFrame',background=BG)
        s.configure('Panel.TFrame',background=PANEL)
        s.configure('Inset.TFrame',background=PANEL2)
        s.configure('TLabel',background=BG,foreground=FG)
        s.configure('Muted.TLabel',background=BG,foreground=MUTED)
        s.configure('Title.TLabel',font=(FONT,22,'bold'),background=BG,foreground=FG)
        s.configure('SubTitle.TLabel',font=(FONT,12),background=BG,foreground=MUTED)
        s.configure('Heading.TLabel',font=(FONT,13,'bold'),background=BG,foreground=FG)
        s.configure('Panel.TLabel',background=PANEL,foreground=FG)
        s.configure('PanelMuted.TLabel',background=PANEL,foreground=MUTED)
        s.configure('TButton',background=PANEL2,foreground=FG,borderwidth=0,
                    padding=(14,10),relief='flat')
        s.map('TButton',background=[('active','#304665'),('disabled',PANEL)],
              foreground=[('disabled','#6E7990')])
        s.configure('Accent.TButton',background=ACCENT,foreground='#071326',
                    font=(FONT,10,'bold'),padding=(17,11))
        s.map('Accent.TButton',background=[('active','#8BB8FF'),('disabled','#3B5470')])
        s.configure('Danger.TButton',background='#6B2735',foreground=FG)
        s.map('Danger.TButton',background=[('active','#9A394A')])
        s.configure('TEntry',fieldbackground=PANEL2,foreground=FG,insertcolor=FG,
                    bordercolor=BORDER,lightcolor=BORDER,darkcolor=BORDER,padding=8)
        s.configure('TCombobox',fieldbackground=PANEL2,background=PANEL2,
                    foreground=FG,arrowcolor=FG,bordercolor=BORDER,padding=7)
        s.map('TCombobox',fieldbackground=[('readonly',PANEL2)],
              foreground=[('readonly',FG)])
        # The ttk style is spelled 'TLabelframe' (lower-case f); 'TLabelFrame' matched
        # nothing, so the section boxes kept clam's light border and had no padding.
        s.configure('TLabelframe',background=BG,foreground=FG,bordercolor=BORDER,
                    lightcolor=BG,darkcolor=BG,padding=12)
        s.configure('TLabelframe.Label',background=BG,foreground=ACCENT,font=(FONT,11,'bold'))
        s.configure('TProgressbar',troughcolor=PANEL2,background=ACCENT,borderwidth=0)
        s.configure('Treeview',background=PANEL,foreground=FG,fieldbackground=PANEL,
                    bordercolor=BORDER,rowheight=30)
        s.map('Treeview',background=[('selected','#234975')],foreground=[('selected','#FFFFFF')])
        s.configure('Treeview.Heading',background=PANEL2,foreground=FG,font=(FONT,10,'bold'),relief='flat')
        s.configure('TRadiobutton',background=BG,foreground=FG)

    def _layout(self):
        self.sidebar=Frame(self,bg=PANEL,width=240)
        self.sidebar.pack(side='left',fill='y')
        self.sidebar.pack_propagate(False)
        Frame(self.sidebar,bg=ACCENT,height=6).pack(fill='x')
        from tkinter import Label, Button
        Label(self.sidebar,text='◈  CIPHERSHARE',bg=PANEL,fg=FG,
              font=(FONT,15,'bold'),anchor='w').pack(fill='x',padx=22,pady=(28,2))
        Label(self.sidebar,text='CRYPTOGRAPHY WORKSTATION',bg=PANEL,fg=MUTED,
              font=(FONT,8,'bold'),anchor='w').pack(fill='x',padx=24,pady=(0,35))
        self.nav_buttons={}
        icons={'Encrypt & Share':'🔒', 'Receive & Decrypt':'🔓',
               'Key Pairs':'🔑',
               'Comparison Lab':'▥','Attack Laboratory':'⌕',
               'Integrity Lab':'✓','Reports & Results':'▤'}
        for page in icons:
            b=Button(self.sidebar,text=f'{icons[page]}   {page}',
                     bg=PANEL,fg=FG,activebackground=PANEL2,activeforeground=FG,
                     borderwidth=0,anchor='w',font=(FONT,11),cursor='hand2',
                     padx=22,pady=14,command=lambda p=page:self.show(p))
            b.pack(fill='x',padx=10,pady=3)
            self.nav_buttons[page]=b
        Label(self.sidebar,text='CYC-205  |  LAB PROJECT',bg=PANEL,fg=MUTED,
              font=(FONT,9),anchor='w',wraplength=200).pack(side='bottom',fill='x',padx=24,pady=25)
        self.right=ttk.Frame(self)
        self.right.pack(side='left',fill='both',expand=True)
        self.status_label=ttk.Label(self.right,text='',style='Muted.TLabel',anchor='w')
        self.status_label.pack(side='bottom',fill='x',padx=22,pady=9)
        self.separator=ttk.Separator(self.right,orient='horizontal')
        self.separator.pack(side='bottom',fill='x')
        self.viewport=ttk.Frame(self.right)
        self.viewport.pack(side='top',fill='both',expand=True)

    def _page(self,name,title,subtitle):
        frame=ttk.Frame(self.viewport)
        self.pages[name]=frame
        ttk.Label(frame,text=title,style='Title.TLabel').pack(anchor='w',padx=28,pady=(22,3))
        ttk.Label(frame,text=subtitle,style='SubTitle.TLabel',wraplength=850).pack(anchor='w',padx=28,pady=(0,15))
        scroller=ttk.Frame(frame)
        scroller.pack(fill='both',expand=True,padx=(28,17),pady=(0,15))
        canvas=Canvas(scroller,bg=BG,highlightthickness=0,borderwidth=0)
        scrollbar=ttk.Scrollbar(scroller,orient='vertical',command=canvas.yview)
        canvas.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side='right',fill='y')
        canvas.pack(side='left',fill='both',expand=True)
        content=ttk.Frame(canvas)
        window=canvas.create_window((0,0),window=content,anchor='nw')
        def update_region(event=None):
            canvas.configure(scrollregion=canvas.bbox('all'))
        content.bind('<Configure>',update_region)
        canvas.bind('<Configure>',lambda event:canvas.itemconfigure(window,width=event.width))
        self.page_canvases[name]=canvas   # scrolled by _on_wheel while this page is shown
        return content

    def _bind_mouse_wheel(self):
        # One app-wide handler scrolls whichever page is visible. The earlier
        # <Enter>/<Leave> bindings on each canvas removed the handler whenever the
        # pointer moved from bare canvas onto a child widget, and left it running
        # on top of the text boxes' and combo boxes' own wheel behaviour.
        self.bind_all('<MouseWheel>',self._on_wheel)
        x11=self.tk.call('tk','windowingsystem')=='x11'
        if x11:
            self.bind_all('<Button-4>',self._on_wheel);self.bind_all('<Button-5>',self._on_wheel)
        # A ttk combobox changes its value on a wheel turn, so scrolling a page with
        # the pointer over "Encryption engine" silently switched the cipher.
        for sequence in ('<MouseWheel>',)+(('<Button-4>','<Button-5>') if x11 else ()):
            self.unbind_class('TCombobox',sequence)

    def _on_wheel(self,event):
        widget=event.widget
        if isinstance(widget,str):return   # a combobox drop-down list scrolls itself
        if widget.winfo_toplevel() is not self:return
        if widget.winfo_class() in ('Text','Treeview','Listbox'):
            top,bottom=widget.yview()
            if top>0.0 or bottom<1.0:return   # it has its own content to scroll
        canvas=self.page_canvases.get(self.active_page)
        if canvas is None:return
        top,bottom=canvas.yview()
        if top<=0.0 and bottom>=1.0:return   # the whole page is already visible
        if event.num==4: units=-3.0
        elif event.num==5: units=3.0
        elif sys.platform=='darwin': units=-float(event.delta)
        else: units=-event.delta/40.0   # one wheel notch (120) scrolls three lines
        # Precision touchpads send many small deltas; add them up rather than
        # rounding each one down to "no movement".
        self._wheel_units+=units
        whole=int(self._wheel_units)
        if whole:
            self._wheel_units-=whole
            canvas.yview_scroll(whole,'units')

    def _build_pages(self):
        self._build_encrypt()
        self._build_receive()
        self._build_keys()
        self._build_compare()
        self._build_attack()
        self._build_integrity()
        self._build_reports()

    def show(self,name):
        if self.active_page is not None:
            self.pages[self.active_page].pack_forget()
            self.nav_buttons[self.active_page].configure(bg=PANEL,fg=FG)
        self.active_page=name
        self.pages[name].pack(fill='both',expand=True)
        self.nav_buttons[name].configure(bg='#243D5D',fg='#9DC7FF')

    def _status(self,text,error=False):
        self.status_label.configure(text=('●  ERROR  |  ' if error else '●  ') + str(text),
                                    foreground=RED if error else MUTED)

    def _field(self,parent,title,var,row,*,width=44,secret=False,column=0):
        ttk.Label(parent,text=title).grid(row=row,column=column,sticky='w',pady=(9,4))
        e=ttk.Entry(parent,textvariable=var,width=width,show='•' if secret else '')
        e.grid(row=row+1,column=column,sticky='ew',padx=(0,12),pady=(0,5))
        return e

    def _picker(self,parent,title,var,row,kind='text'):
        ttk.Label(parent,text=title,style='Heading.TLabel').grid(row=row,column=0,sticky='w',pady=(5,6))
        ttk.Entry(parent,textvariable=var).grid(row=row+1,column=0,sticky='ew',padx=(0,10))
        if kind=='package':
            command=lambda:self._browse(var,[('CipherShare packages','*.cshare *.cshare.txt'),('Text transport package','*.txt'),('All files','*.*')])
        elif kind=='public':
            command=lambda:self._browse(var,[('CipherShare public key','*.cspub'),('All files','*.*')])
        elif kind=='private':
            command=lambda:self._browse(var,[('CipherShare private key','*.cskey'),('All files','*.*')])
        elif kind=='source':
            # The post-quantum modes take any file; the other modes need UTF-8 text.
            command=lambda:self._browse(var,[('All files','*.*')] if self.enc['mode'].get() in PQ_METHODS
                                        else [('Text files','*.txt'),('All files','*.*')])
        else:
            command=lambda:self._browse(var,[('Text files','*.txt'),('All files','*.*')])
        ttk.Button(parent,text='Browse File',command=command).grid(row=row+1,column=1,sticky='ew')

    def _browse(self,var,types):
        path=filedialog.askopenfilename(filetypes=types)
        if path: var.set(path)

    def _output_path(self,default,ext,filetype):
        path=filedialog.asksaveasfilename(defaultextension=ext,initialfile=default,
            filetypes=[(filetype,'*'+ext),('All files','*.*')])
        if not path: return None
        if Path(path).exists():
            messagebox.showerror('Choose another filename',
                                 'CipherShare never overwrites an existing file. Choose an unused filename.')
            return None
        return path

    def _text(self,parent,height=9):
        obj=ScrolledText(parent,height=height,bg=PANEL2,fg=FG,insertbackground=FG,
            selectbackground='#31507B',relief='flat',font=('Consolas' if sys.platform.startswith('win') else 'DejaVu Sans Mono',10),
            padx=13,pady=11,wrap='word')
        return obj

    def _write_text(self,widget,content):
        widget.configure(state='normal')
        widget.delete('1.0',END)
        widget.insert('1.0',content)
        widget.configure(state='disabled')

    def _threaded(self,worker,done):
        if self.current_job:
            messagebox.showinfo('Operation in progress','A task is already running. Complete or cancel it first.')
            return
        self.current_job=True
        self.cancel_event.clear()
        self._status('Working...')
        def run():
            try:
                result=worker()
            except Exception as ex:
                self.work_queue.put(('error',str(ex)))
            else:
                self.work_queue.put(('done',done,result))
        threading.Thread(target=run,daemon=True).start()

    def _poll_queue(self):
        try:
            while True:
                item=self.work_queue.get_nowait()
                if item[0]=='error':
                    self.current_job=False   # the background task itself has ended
                    self._on_error(item[1])
                elif item[0]=='done':
                    self._done(item[1],item[2])
                elif item[0]=='progress':
                    self._bench_tick(item[1],item[2])
                elif item[0]=='share_status':
                    self._status(item[1])
        except queue.Empty:
            pass
        self.after(75,self._poll_queue)

    def _on_error(self,error):
        # Does not touch current_job: this also reports errors raised outside a
        # background task, and clearing the flag there let a second task start
        # while the first was still running.
        self._status(error,error=True)
        messagebox.showerror('CipherShare',error)

    def _done(self,callback,result):
        self.current_job=False
        try:
            callback(result)
        except Exception as ex:
            self._on_error(str(ex))

    def _get_encrypt_options(self):
        return {'shift':self.enc['shift'].get(),'vigenere_key':self.enc['vig'].get(),
                'transposition_key':self.enc['trans'].get(),
                'hmac_key':self.enc['hmac'].get(),'aes_key':self.enc['aes'].get()}

    def _get_receive_options(self):
        return {'shift':self.recv['shift'].get(),'vigenere_key':self.recv['vig'].get(),
                'transposition_key':self.recv['trans'].get(),
                'hmac_key':self.recv['hmac'].get(),'aes_key':self.recv['aes'].get()}

    def _private_key_source(self):
        """Private key file and passphrase from Receive & Decrypt (read on the UI thread)."""
        return self.recv_private.get().strip(), self.recv_passphrase.get()

    def _build_encrypt(self):
        p=self._page('Encrypt & Share','Encrypt & Share',"Encrypt a file, then hand the encrypted package straight to WhatsApp.")
        files=ttk.LabelFrame(p,text='01   SELECT FILE')
        files.pack(fill='x',pady=(0,12))
        files.columnconfigure(0,weight=1)
        self._picker(files,'Source document',self.enc_file,0,'source')
        controls=ttk.LabelFrame(p,text='02   ENCRYPTION SETTINGS')
        controls.pack(fill='x',pady=(0,12))
        controls.columnconfigure(0,weight=1); controls.columnconfigure(1,weight=1)
        ttk.Label(controls,text='Encryption engine').grid(row=0,column=0,sticky='w')
        method=ttk.Combobox(controls,textvariable=self.enc['mode'],state='readonly',values=METHODS)
        method.grid(row=1,column=0,columnspan=2,sticky='ew',pady=(4,4))
        method.bind('<<ComboboxSelected>>',lambda e:self._enc_update_mode())
        self.enc_mode_help=ttk.Label(controls,style='Muted.TLabel',wraplength=820,justify='left')
        self.enc_mode_help.grid(row=5,column=0,columnspan=2,sticky='w',pady=(0,6))
        self.pq_options=ttk.Frame(controls)
        self.pq_options.grid(row=4,column=0,columnspan=2,sticky='ew')
        self.pq_options.columnconfigure(0,weight=1)
        self._picker(self.pq_options,"Recipient's public key file (.cspub)",self.pq_recipient,0,'public')
        self.pq_recipient_info=ttk.Label(self.pq_options,style='Muted.TLabel',wraplength=820,justify='left')
        self.pq_recipient_info.grid(row=2,column=0,columnspan=2,sticky='w',pady=(8,4))
        self.pq_recipient.trace_add('write',lambda *args:self._pq_recipient_changed())
        self._pq_recipient_changed()
        self.classical_options=ttk.Frame(controls)
        self.classical_options.grid(row=2,column=0,columnspan=2,sticky='ew')
        self.classical_options.columnconfigure(0,weight=1)
        self.classical_options.columnconfigure(1,weight=1)
        self._field(self.classical_options,'Caesar shift (0–25)',self.enc['shift'],0,column=0)
        self._field(self.classical_options,'Vigenère keyword',self.enc['vig'],0,column=1)
        self._field(self.classical_options,'Transposition keyword',self.enc['trans'],2,column=0)
        self._field(self.classical_options,'HMAC-SHA256 key (64 hex characters)',self.enc['hmac'],2,column=1)
        ttk.Button(self.classical_options,text='Generate New Classical Keys',
                   command=self._generate_classical).grid(row=4,column=0,sticky='w',pady=8)
        ttk.Label(self.classical_options,
                  text='Sender chooses all 4 settings. Receiver needs ONLY the HMAC secret; '
                       'the other 3 settings are encrypted inside the package.',
                  style='Muted.TLabel',wraplength=820).grid(row=5,column=0,columnspan=2,sticky='w',pady=(4,8))
        self.aes_options=ttk.Frame(controls)
        self.aes_options.grid(row=3,column=0,columnspan=2,sticky='ew')
        self.aes_options.columnconfigure(0,weight=1)
        self._field(self.aes_options,'AES-256 key (base64)',self.enc['aes'],0)
        ttk.Button(self.aes_options,text='Generate New AES Key',
                   command=lambda:self.enc['aes'].set(new_aes_key())).grid(row=2,column=0,sticky='w',pady=6)
        actions=ttk.Frame(p)
        actions.pack(fill='x',pady=5)
        ttk.Button(actions,text='🔒  Encrypt & Create Package',style='Accent.TButton',
                   command=self._encrypt).pack(side='left',padx=(0,10))
        # Shared-key helpers: switched off in the post-quantum modes, which have no shared key.
        self.enc_key_buttons=(
            ttk.Button(actions,text='Copy Receiver Key',command=self._copy_sender_keys),
            ttk.Button(actions,text='Use Key in Receiver',command=self._copy_to_receiver))
        for button in self.enc_key_buttons:
            button.pack(side='left',padx=5)
        self._enc_update_mode()
        results=ttk.LabelFrame(p,text='03   RESULT & WHATSAPP SHARING')
        results.pack(fill='both',expand=True,pady=(10,0))
        self.encrypt_result=self._text(results,5)
        self.encrypt_result.pack(fill='both',expand=True,pady=(0,10))
        self._write_text(self.encrypt_result,'Encrypted package details appear here after clicking Encrypt.')
        share=ttk.Frame(results)
        share.pack(fill='x')
        ttk.Button(share,text='📤  Share to WhatsApp',style='Accent.TButton',
                   command=self._share_direct).pack(side='left',padx=(0,8))
        ttk.Button(share,text='Copy Package Path',command=self._copy_package_path).pack(side='left',padx=(0,8))
        ttk.Button(share,text='Open Folder',command=self._open_output_folder).pack(side='left')
        manual=ttk.Frame(results)
        manual.pack(fill='x',pady=(10,0))
        ttk.Label(manual,text='Or open one chat by number (+country code)').pack(side='left',padx=(0,8))
        ttk.Entry(manual,textvariable=self.phone,width=22).pack(side='left',padx=(0,8))
        ttk.Button(manual,text='Open Chat, Attach Manually',command=self._whatsapp).pack(side='left')
        ttk.Label(results,text='Share to WhatsApp opens the Windows share window with the encrypted file already attached: '
                               'choose WhatsApp, pick the chat and press Send. CipherShare never sends anything by itself. '
                               'Never share secret keys in the same chat.',
                  style='Muted.TLabel',wraplength=850).pack(anchor='w',pady=(10,0))

    def _enc_update_mode(self):
        mode=self.enc['mode'].get()
        visible=(self.pq_options if mode in PQ_METHODS else
                 self.aes_options if mode==AES else self.classical_options)
        for frame in (self.classical_options,self.aes_options,self.pq_options):
            if frame is visible: frame.grid()
            else: frame.grid_remove()
        for button in getattr(self,'enc_key_buttons',()):
            button.state(['disabled'] if mode in PQ_METHODS else ['!disabled'])
        self.enc_mode_help.configure(text={
            PQ_MLKEM:'Post-quantum: ML-KEM-768 (FIPS 203) locks a fresh AES-256 key to the recipient\'s public key. '
                     'Any file type. No secret key is sent.',
            PQ_X25519_MLKEM:'Post-quantum, combined: ML-KEM-768 together with X25519, so the file stays private '
                            'unless BOTH are broken. Any file type. No secret key is sent.',
            AES:'Modern symmetric encryption with one shared AES-256 key. UTF-8 text files.',
        }.get(mode,'Classical cipher for teaching: it does not protect real data. UTF-8 text files.'))

    def _pq_recipient_changed(self):
        path=self.pq_recipient.get().strip()
        if not path:
            text=('No secret key is exchanged in this mode. Ask the recipient for their public key file '
                  '(made on the Key Pairs page) and choose it here.')
        else:
            try:
                key=load_public_key(path)
                text=(f'Key label: {key["owner"]}   (only a label: anyone can type any name)\n'
                      f'Fingerprint: {format_fingerprint(key["fingerprint"],"   ")}\n'
                      'Before encrypting, confirm this fingerprint with the recipient by voice or in person.')
            except CipherShareError as ex:
                text='Cannot use this file: '+str(ex)
        self.pq_recipient_info.configure(text=text)

    def _generate_classical(self):
        keys=new_classical_keys()
        for control,key in (('shift','shift'),('vig','vigenere'),('trans','transposition'),('hmac','hmac')):
            self.enc[control].set(str(keys[key]))
        self._status('Generated sender cipher settings and a random 256-bit HMAC secret. The HMAC secret also unlocks the protected key bundle.')

    def _copy_sender_keys(self):
        mode=self.enc['mode'].get()
        if mode in PQ_METHODS:
            self._status('Post-quantum modes have no shared key to copy: the receiver opens the package with their own private key.')
            return
        if mode==AES:
            text=self.enc['aes'].get()
        else:
            text=self.enc['hmac'].get()
        self.clipboard_clear();self.clipboard_append(text)
        self._status('Single receiver key copied (without a label). Share ONLY through a separate trusted channel.')

    def _copy_to_receiver(self):
        mode=self.enc['mode'].get()
        if mode in PQ_METHODS:
            self._status('Post-quantum modes have no shared key. For a same-computer demonstration use the Key Pairs page.')
            return
        key = 'aes' if mode == AES else 'hmac'
        self.recv[key].set(self.enc[key].get())
        self._status('Copied only the shared receiver key for the same-computer lab demonstration.')

    def _encrypt(self):
        path=self.enc_file.get().strip()
        mode=self.enc['mode'].get()
        post_quantum=mode in PQ_METHODS
        if not path:
            messagebox.showwarning('Choose file','Please select a file first.' if post_quantum
                                   else 'Please select a UTF-8 text file first.');return
        recipient_path=self.pq_recipient.get().strip()
        if post_quantum:
            try:
                require_pq()   # say so before asking where to save
            except CipherShareError as ex:
                self._on_error(str(ex));return
            if not recipient_path:
                messagebox.showwarning('Choose recipient key',"Choose the recipient's public key file (.cspub) first.");return
        default=safe_name(Path(path).stem)+'.cshare'
        destination=self._output_path(default,'.cshare','CipherShare encrypted package')
        if not destination:return
        opts=self._get_encrypt_options()
        def worker():
            start=perf_counter_ns()
            if post_quantum:
                data=read_any_file(path)
                package, metrics=make_package(data,mode,Path(path).name,
                                              recipient_key=load_public_key(recipient_path))
            else:
                data=read_text_file(path)
                package, metrics=make_package(data,mode,Path(path).name,**opts)
            save_package(destination,package)
            metrics['end_to_end_ms']=(perf_counter_ns()-start)/1e6
            return data,package,metrics
        def done(result):
            data,package,m=result
            self.encrypted_path=destination
            self.records.append(log_entry('encrypt',mode,len(data),m,details='authenticated package created'))
            self._refresh_reports()
            if post_quantum:
                closing=('Locked to the public key with fingerprint\n'
                         f'{format_fingerprint(package["header"]["recipient_key"])}\n'
                         'Only the matching private key can open it. No secret key exists to share.')
            elif mode==AES:
                closing='The AES-256 secret key is NOT stored inside the package.'
            else:
                closing='Cipher settings are encrypted inside the package. The HMAC secret key is NOT stored.'
            self._write_text(self.encrypt_result,
                f'SUCCESS — Encrypted package saved\n{destination}\n\nAlgorithm: {mode}\n'
                f'Plaintext: {len(data):,} bytes | Package: {Path(destination).stat().st_size:,} bytes\n'
                f'Ciphertext SHA-256: {ciphertext_sha256(package)}\n'
                f'Cipher processing: {m["cipher_ms"]:.3f} ms | Authentication: {m["auth_ms"]:.3f} ms\n'
                f'Protected-key wrapping: {m.get("key_wrap_ms",0):.3f} ms\n'
                f'End-to-end (read + encrypt + package + save): {m["end_to_end_ms"]:.3f} ms\n'
                + closing)
            self._status('Encrypted package created. Click Share to WhatsApp to hand it to a chat.')
        self._threaded(worker,done)

    def _share_file(self,source,name,description):
        """Offer one file in the Windows share window, already attached."""
        if not share_window_supported():
            raise CipherShareError('The share window needs Windows 10 or 11.')
        folder=Path(tempfile.mkdtemp(prefix=SHARE_FOLDER_PREFIX))
        SHARE_FOLDERS.append(folder)
        (folder/name).write_bytes(Path(source).read_bytes())
        if self._share_window is None:
            self._share_window=WindowsShareWindow(int(self.wm_frame(),16))
        self._share_window.show(str(folder),name,description)

    def _share_direct(self):
        """Open the share window with the package attached. The user picks WhatsApp
        and the chat there and presses Send; this program sends nothing itself."""
        if not self.encrypted_path or not Path(self.encrypted_path).is_file():
            messagebox.showwarning('Encrypt first', 'Encrypt a file and create its package before sharing.')
            return
        source=Path(self.encrypted_path)
        # Same .cshare.txt transport name as the manual route, so receivers see one kind of file.
        name=source.name+'.txt' if source.suffix.lower()=='.cshare' else source.name
        try:
            self._share_file(source,name,'Encrypted CipherShare package')
        except (CipherShareError,OSError) as ex:
            self._status('Could not open the share window.',error=True)
            messagebox.showerror('Cannot open the share window',
                str(ex)+'\n\nUse "Open Chat, Attach Manually" instead.')
            return
        self._status('Share window opened with the encrypted file attached. Choose WhatsApp, pick the chat and press Send.')

    def _whatsapp(self):
        """Open recipient chat only. User attaches and sends the document."""
        if not self.encrypted_path or not Path(self.encrypted_path).is_file():
            messagebox.showwarning('Encrypt first', 'Encrypt a file and create its package before sharing.')
            return
        try:
            link = whatsapp_chat_url(self.phone.get())
            transfer = prepare_whatsapp_attachment(self.encrypted_path)
        except (CipherShareError, OSError) as ex:
            messagebox.showerror('Cannot open WhatsApp', str(ex))
            return
        try:
            webbrowser.open(link)
        except Exception as ex:
            messagebox.showerror('Browser error', 'Could not open WhatsApp: ' + str(ex))
            return
        self._status('WhatsApp recipient chat opened. Attach the document manually; nothing was sent.')
        messagebox.showinfo('Attach document manually',
            'The recipient chat has been opened in your browser.\n\n'
            'Now click the paperclip / Attach button in WhatsApp, choose Document, '
            'select the file below, and press Send yourself.\n\n'
            + str(transfer) + '\n\n'
            'Use Open Folder in CipherShare to locate the file. '
            'The package contains encrypted data, authentication information, and encrypted cipher settings, but NOT the secret HMAC key.\n\n'
            'CipherShare has NOT sent a message or uploaded any file.')

    def _copy_package_path(self):
        if self.encrypted_path:
            self.clipboard_clear();self.clipboard_append(self.encrypted_path)
            self._status('Saved package path copied to clipboard.')
        else: messagebox.showwarning('No package','Encrypt a document first.')

    def _open_output_folder(self):
        if not self.encrypted_path:
            messagebox.showwarning('No package','Encrypt a document first.');return
        folder=str(Path(self.encrypted_path).parent)
        try:
            if os.name=='nt': os.startfile(folder)
            elif sys.platform=='darwin': subprocess.Popen(['open',folder])
            else: subprocess.Popen(['xdg-open',folder])
        except Exception as ex: messagebox.showinfo('Folder',folder+'\n\n'+str(ex))

    def _build_receive(self):
        p=self._page('Receive & Decrypt','Receive & Decrypt','Import a .cshare package, authenticate it, and recover the exact original file.')
        f=ttk.LabelFrame(p,text='01   OPEN RECEIVED PACKAGE')
        f.pack(fill='x',pady=(0,12));f.columnconfigure(0,weight=1)
        self._picker(f,'Encrypted package',self.recv_file,0,'package')
        ttk.Button(f,text='Inspect Package',command=self._inspect_receive).grid(row=2,column=0,sticky='w',pady=8)
        self.package_info=ttk.Label(f,text='No package loaded.',style='Muted.TLabel')
        self.package_info.grid(row=3,column=0,columnspan=2,sticky='w')
        k=ttk.LabelFrame(p,text='02   RECEIVER KEYS')
        k.pack(fill='x',pady=(0,12));k.columnconfigure(0,weight=1);k.columnconfigure(1,weight=1)
        self.recv_hmac_frame = ttk.Frame(k)
        self.recv_hmac_frame.grid(row=0,column=0,columnspan=2,sticky='ew')
        self.recv_hmac_frame.columnconfigure(0,weight=1)
        self._field(self.recv_hmac_frame,'Shared secret HMAC key (64 hex characters)',
                    self.recv['hmac'],0,column=0,secret=True)
        self.recv_legacy_frame = ttk.Frame(k)
        self.recv_legacy_frame.grid(row=1,column=0,columnspan=2,sticky='ew')
        self.recv_legacy_frame.columnconfigure(0,weight=1)
        self.recv_legacy_frame.columnconfigure(1,weight=1)
        self._field(self.recv_legacy_frame,'Legacy Caesar shift',self.recv['shift'],0,column=0)
        self._field(self.recv_legacy_frame,'Legacy Vigenère keyword',self.recv['vig'],0,column=1)
        self._field(self.recv_legacy_frame,'Legacy transposition keyword',self.recv['trans'],2,column=0)
        self.recv_aes_frame = ttk.Frame(k)
        self.recv_aes_frame.grid(row=2,column=0,columnspan=2,sticky='ew')
        self.recv_aes_frame.columnconfigure(0,weight=1)
        self._field(self.recv_aes_frame,'AES-256 key (base64)',self.recv['aes'],0,column=0,secret=True)
        self.recv_pq_frame = ttk.Frame(k)
        self.recv_pq_frame.grid(row=3,column=0,columnspan=2,sticky='ew')
        self.recv_pq_frame.columnconfigure(0,weight=1)
        self._picker(self.recv_pq_frame,'Your private key file (.cskey)',self.recv_private,0,'private')
        self._field(self.recv_pq_frame,'Private key passphrase',self.recv_passphrase,2,column=0,secret=True)
        self.recv_key_help = ttk.Label(k,style='Muted.TLabel',wraplength=850,justify='left')
        self.recv_key_help.grid(row=4,column=0,columnspan=2,sticky='w',pady=(8,0))
        self._recv_update_mode(None)
        ttk.Button(p,text='🔓  Verify & Decrypt',style='Accent.TButton',
                   command=self._decrypt).pack(anchor='w',pady=(0,12))
        r=ttk.LabelFrame(p,text='03   DECRYPTION RESULT')
        r.pack(fill='both',expand=True)
        self.decrypt_result=self._text(r,8);self.decrypt_result.pack(fill='both',expand=True)
        self._write_text(self.decrypt_result,'Verification and decryption status appears here.')

    def _recv_update_mode(self, package):
        post_quantum = package is not None and package['header']['algorithm'] in PQ_METHODS
        if post_quantum:
            self.recv_pq_frame.grid()
        else:
            self.recv_pq_frame.grid_remove()
        if package is None:
            self.recv_hmac_frame.grid()
            self.recv_legacy_frame.grid_remove()
            self.recv_aes_frame.grid_remove()
            self.recv_key_help.configure(text='For new classical packages, enter ONLY the shared HMAC key. '
                                              'CipherShare unlocks the original Caesar, Vigenère and transposition settings internally. '
                                              'Post-quantum packages ask for your private key file after Inspect Package.')
        elif post_quantum:
            self.recv_hmac_frame.grid_remove()
            self.recv_legacy_frame.grid_remove()
            self.recv_aes_frame.grid_remove()
            self.recv_key_help.configure(
                text='This package is locked to the key pair with fingerprint\n'
                     f'{format_fingerprint(package["header"]["recipient_key"],"   ")}\n'
                     'Open it with that key pair\'s private key file and passphrase. No shared secret is needed. '
                     'A valid package shows it was not altered; it does not show who made it.')
        elif package['header']['algorithm'] == AES:
            self.recv_hmac_frame.grid_remove()
            self.recv_legacy_frame.grid_remove()
            self.recv_aes_frame.grid()
            self.recv_key_help.configure(text='AES-GCM uses its own AES-256 key, not the classical HMAC secret.')
        elif package['header']['version'] == 2:
            self.recv_hmac_frame.grid()
            self.recv_legacy_frame.grid_remove()
            self.recv_aes_frame.grid_remove()
            self.recv_key_help.configure(text='Only the HMAC secret is needed. CipherShare verifies the package '
                                              'and decrypts the protected key settings automatically.')
        else:
            self.recv_hmac_frame.grid()
            self.recv_legacy_frame.grid()
            self.recv_aes_frame.grid_remove()
            self.recv_key_help.configure(text='This is an older v1 package. It has no encrypted settings bundle, '
                                              'so the three classical keys must still be entered. '
                                              'Re-encrypt it to enable single-key receiving.')

    def _inspect_receive(self):
        path=self.recv_file.get().strip()
        if not path:   # an empty path used to surface as "Permission denied: '.'"
            messagebox.showwarning('Select package','Select a received .cshare package first.');return
        try:
            pkg=load_package(path)
            hdr=pkg['header']
            self.package_info.configure(text=f'Algorithm: {hdr["algorithm"]}   |   '
              f'Original name: {safe_name(hdr["original_name"])}   |   {hdr["original_bytes"]:,} bytes   |   '
              f'Package version: {hdr["version"]}')
            self._recv_update_mode(pkg)
        except Exception as ex: self._on_error(str(ex))

    def _decrypt(self):
        path=self.recv_file.get().strip()
        if not path:
            messagebox.showwarning('Select package','Select a received .cshare package first.');return
        try:
            package=load_package(path)
            self._recv_update_mode(package)
        except Exception as ex:
            self._on_error(str(ex));return
        post_quantum=package['header']['algorithm'] in PQ_METHODS
        name=safe_name(package['header']['original_name'])
        if post_quantum:   # any file type: keep the original extension
            output=self._output_path(name,Path(name).suffix,'Recovered file')
        else:
            output=self._output_path(name,'.txt','Recovered text file')
        if not output:return
        opts=self._get_receive_options()
        private_source=self._private_key_source()
        def worker():
            if post_quantum:
                # Unlocking the private key is deliberately slow (scrypt), so it is
                # kept out of the timings: it is a one-off cost, not part of decryption.
                opts['private_key']=unlock_private_key(*private_source)
            start=perf_counter_ns()
            data,metrics=decrypt_package(package,**opts)
            write_new(output,data)  # only save after all authentication and plaintext-key checks pass
            metrics['end_to_end_ms']=(perf_counter_ns()-start)/1e6
            return data,metrics
        def done(result):
            data,m=result
            self.records.append(log_entry('decrypt',get_package_method(package),len(data),m,
                                          details='verification PASS, recovered bytes saved'))
            self._refresh_reports()
            self._write_text(self.decrypt_result,
                f'✓ AUTHENTICATION PASSED — ORIGINAL FILE RECOVERED\n\nSaved to:\n{output}\n\n'
                f'Recovered bytes: {len(data):,}\nSHA-256 of recovered file: {hashlib.sha256(data).hexdigest()}\n'
                f'Decryption time: {m["cipher_ms"]:.3f} ms\n'
                f'Authentication: {m["auth_ms"]:.3f} ms (for AES-GCM included in decryption)\n'
                f'Protected-key unlocking: {m.get("key_unlock_ms",0):.3f} ms\n'
                f'End-to-end: {m["end_to_end_ms"]:.3f} ms')
            self._status('Authentication passed; original bytes recovered and saved.')
        self._threaded(worker,done)

    def _build_keys(self):
        p=self._page('Key Pairs','Post-Quantum Key Pairs',
            'Make your key pair once. Give the public key file to anyone who sends you files; '
            'keep the private key file and its passphrase to yourself.')
        if not PQ_SUPPORTED:
            ttk.Label(p,text='Not available on this computer: the installed "cryptography" package has no ML-KEM. '
                             'Run  python -m pip install --upgrade cryptography  and start CipherShare again.',
                      foreground=RED,background=BG,wraplength=850,justify='left').pack(anchor='w',pady=(0,10))
        g=ttk.LabelFrame(p,text='01   CREATE YOUR KEY PAIR')
        g.pack(fill='x',pady=(0,12));g.columnconfigure(0,weight=1);g.columnconfigure(1,weight=1)
        self._field(g,'Name shown on the key (a label for senders)',self.key_owner,0,column=0)
        self._field(g,f'Passphrase for the private key (at least {MIN_PASSPHRASE_CHARS} characters)',
                    self.key_pass,2,column=0,secret=True)
        self._field(g,'Repeat passphrase',self.key_pass2,2,column=1,secret=True)
        bar=ttk.Frame(g);bar.grid(row=4,column=0,columnspan=2,sticky='w',pady=8)
        ttk.Button(bar,text='🔑  Generate & Save Key Pair',style='Accent.TButton',
                   command=self._generate_keys).pack(side='left',padx=(0,10))
        ttk.Button(bar,text='Share My Public Key',command=self._share_public_key).pack(side='left',padx=(0,10))
        ttk.Button(bar,text='Use My Keys on This Computer',command=self._use_my_keys).pack(side='left')
        ttk.Label(g,text='One key pair holds an ML-KEM-768 key and an X25519 key and works with both post-quantum engines. '
                         'A forgotten passphrase cannot be recovered: files locked to that key pair stay locked.',
                  style='Muted.TLabel',wraplength=820,justify='left').grid(row=5,column=0,columnspan=2,sticky='w',pady=(4,4))
        c=ttk.LabelFrame(p,text='02   CHECK A PUBLIC KEY YOU RECEIVED')
        c.pack(fill='x',pady=(0,12));c.columnconfigure(0,weight=1)
        self._picker(c,'Public key file (.cspub)',self.key_check,0,'public')
        bar=ttk.Frame(c);bar.grid(row=2,column=0,columnspan=2,sticky='w',pady=8)
        ttk.Button(bar,text='Show Fingerprint',command=self._show_public_key).pack(side='left',padx=(0,10))
        ttk.Button(bar,text='Use as Recipient',command=self._use_as_recipient).pack(side='left')
        r=ttk.LabelFrame(p,text='03   KEY DETAILS')
        r.pack(fill='both',expand=True)
        self.keys_result=self._text(r,11);self.keys_result.pack(fill='both',expand=True)
        if PQ_SUPPORTED:
            intro=('No key pair made in this session yet.\n\n'
                   'How it works:\n'
                   '1. The receiver generates a key pair here and sends the .cspub file to the sender.\n'
                   '2. Both compare the fingerprint by voice or in person, so a swapped file is noticed.\n'
                   '3. The sender picks a post-quantum engine on Encrypt & Share and chooses that .cspub file.\n'
                   '4. The receiver opens the package with the .cskey file and its passphrase.\n\n'
                   'The .cskey file never leaves the receiver\'s computer.')
        else:
            intro=('Post-quantum modes are not available on this computer.\n\n'
                   f'The installed "cryptography" package ({cryptography.__version__}) has no ML-KEM. Upgrade it with:\n\n'
                   '    python -m pip install --upgrade cryptography')
        self._write_text(self.keys_result,intro)

    def _generate_keys(self):
        try:
            require_pq()
            owner=validate_owner(self.key_owner.get())
            passphrase=self.key_pass.get()
            passphrase_bytes(passphrase,creating=True)
            if passphrase!=self.key_pass2.get():
                raise CipherShareError('The two passphrases do not match.')
        except CipherShareError as ex:
            self._on_error(str(ex));return
        default=safe_name(re.sub(r'\s+','_',owner))+'_ciphershare.cskey'
        private_path=self._output_path(default,'.cskey','CipherShare private key')
        if not private_path:return
        public_path=str(Path(private_path).with_suffix('.cspub'))
        if Path(public_path).exists():
            messagebox.showerror('Choose another filename',
                'The matching public key file already exists:\n'+public_path+'\n\nChoose an unused filename.')
            return
        def worker():
            identity=generate_identity(owner)
            save_key_file(private_path,private_key_document(identity,passphrase))
            save_key_file(public_path,public_key_document(identity))
            return public_part(identity)
        def done(key):
            self.my_public_path=public_path
            self.recv_private.set(private_path)
            self.key_check.set(public_path)
            self.key_pass.set('');self.key_pass2.set('')
            self.records.append(log_entry('key-pair','MLKEM768+X25519',0,details='key pair created'))
            self._refresh_reports()
            self._write_text(self.keys_result,
                f'KEY PAIR CREATED for "{key["owner"]}"\n\n'
                f'Fingerprint (read this to senders):\n{format_fingerprint(key["fingerprint"])}\n\n'
                f'PUBLIC key  — give to senders:\n{public_path}\n\n'
                f'PRIVATE key — keep, never send:\n{private_path}\n\n'
                'Algorithms: ML-KEM-768 (FIPS 203) and X25519.\n'
                'The private key file is sealed with your passphrase (scrypt, then AES-256-GCM).\n'
                'It is already selected on Receive & Decrypt.')
            self._status('Key pair saved. Send the .cspub file to people who will send you files; keep the .cskey file private.')
        self._threaded(worker,done)

    def _show_public_key(self):
        path=self.key_check.get().strip()
        if not path:
            messagebox.showwarning('Choose key','Choose a public key file (.cspub) first.');return
        try:
            key=load_public_key(path)
        except Exception as ex:
            self._on_error(str(ex));return
        self._write_text(self.keys_result,
            f'PUBLIC KEY FILE\n{path}\n\n'
            f'Key label: {key["owner"]}\n(only a label: anyone can type any name)\n'
            f'Created (as stated in the file): {key["created_utc"] or "not stated"}\n\n'
            f'Fingerprint:\n{format_fingerprint(key["fingerprint"])}\n\n'
            'Ask the owner to read their fingerprint to you by voice or in person. '
            'Use this key only if every group matches.')
        self._status('Public key read. Compare the fingerprint with its owner before using it.')

    def _use_as_recipient(self):
        path=self.key_check.get().strip()
        if not path:
            messagebox.showwarning('Choose key','Choose a public key file (.cspub) first.');return
        try:
            load_public_key(path)
        except Exception as ex:
            self._on_error(str(ex));return
        self.pq_recipient.set(path)
        if self.enc['mode'].get() not in PQ_METHODS:
            self.enc['mode'].set(PQ_X25519_MLKEM)
        self._enc_update_mode()
        self.show('Encrypt & Share')
        self._status('Recipient public key selected. Check its fingerprint, then choose a file and encrypt.')

    def _use_my_keys(self):
        if not self.my_public_path:
            messagebox.showinfo('No key pair yet','Generate a key pair in this session first.');return
        self.key_check.set(self.my_public_path)
        self._use_as_recipient()
        self._status('Same-computer demonstration: your own public key is the recipient and your private key is '
                     'selected on Receive & Decrypt.')

    def _share_public_key(self):
        path=self.my_public_path or self.key_check.get().strip()
        if not path or not Path(path).is_file():
            messagebox.showinfo('No public key','Generate a key pair first, or choose a public key file below.');return
        try:
            load_public_key(path)   # never offer a private key file by mistake
            self._share_file(path,Path(path).name,'CipherShare public key')
        except (CipherShareError,OSError) as ex:
            self._status('Could not open the share window.',error=True)
            messagebox.showerror('Cannot open the share window',
                str(ex)+'\n\nSend this file yourself instead:\n'+str(path))
            return
        self._status('Share window opened with your public key attached. A public key is safe to send to anyone.')

    def _build_compare(self):
        p=self._page('Comparison Lab','Encryption Comparison Lab',
             'Run a median benchmark on the SAME file: educational three-stage hybrid, AES-256-GCM and the post-quantum engines.')
        f=ttk.LabelFrame(p,text='01   SELECT BENCHMARK DATA')
        f.pack(fill='x',pady=(0,10)); f.columnconfigure(0,weight=1)
        self._picker(f,'Test file',self.compare_file,0)
        b=ttk.Frame(f);b.grid(row=2,column=0,columnspan=2,sticky='w',pady=10)
        ttk.Label(b,text='Iterations per method').pack(side='left',padx=(0,8))
        ttk.Combobox(b,textvariable=self.bench_repeat,values=['3','5','10','20'],state='readonly',width=6).pack(side='left')
        ttk.Button(b,text='Run All Algorithms',style='Accent.TButton',command=self._compare).pack(side='left',padx=12)
        ttk.Button(b,text='Cancel',command=self.cancel_event.set).pack(side='left')
        self.bench_progress=ttk.Progressbar(f,maximum=100)
        self.bench_progress.grid(row=3,column=0,columnspan=2,sticky='ew',pady=(4,8))
        self.bench_text=ttk.Label(f,text='Ready for benchmark.',style='Muted.TLabel')
        self.bench_text.grid(row=4,column=0,columnspan=2,sticky='w')
        self.compare_result=self._text(p,12);self.compare_result.pack(fill='x',pady=(4,10))
        self._write_text(self.compare_result,'No measurements yet. Select a file and click Run All Algorithms.')
        self.chart_area=ttk.Frame(p)
        self.chart_area.pack(fill='both',expand=True)

    def _compare(self):
        path=self.compare_file.get().strip()
        if not path: messagebox.showwarning('File required','Please select a benchmark text file.');return
        repeat=int(self.bench_repeat.get())
        self.bench_progress.configure(value=0)
        self.bench_text.configure(text='Starting benchmark...')
        def progress(done,total):
            self.work_queue.put(('progress',done,total))
        def worker():
            data=read_text_file(path)
            result=run_benchmark(data,repeat,progress=progress,cancel_event=self.cancel_event)
            return len(data),result
        def done(out):
            size, results=out
            self.last_results=results
            order=[m for m in BENCH_LABELS if m in results]
            def row(title,cell):
                return f'{title:33}'+''.join(f' {cell(results[m],m):>16}' for m in order)
            lines=[f'BENCHMARK COMPLETED • {size:,} input bytes • {repeat} repetitions per method',
                   'File I/O is NOT included; times are in-memory cryptographic processing only.','',
                   row('METRIC',lambda r,m:BENCH_LABELS[m][0]),
                   '-'*(33+17*len(order)),
                   row('Encrypt median (ms)',lambda r,m:f'{r["encrypt_median_ms"]:.4f}'),
                   row('Decrypt median (ms)',lambda r,m:f'{r["decrypt_median_ms"]:.4f}'),
                   row('Authentication (sum median ms)',lambda r,m:'Included in GCM' if m in MODERN_METHODS
                       else f'{r["authentication_median_ms"]:.4f}'),
                   row('Key protection (median ms)',lambda r,m:'none' if m==AES
                       else f'{r["key_wrap_median_ms"]:.4f}'),
                   row('Key unlocking (median ms)',lambda r,m:'none' if m==AES
                       else f'{r["key_unlock_median_ms"]:.4f}'),
                   row('Package size (bytes)',lambda r,m:f'{r["package_bytes"]:.0f}'),
                   row('Ciphertext byte entropy (0–8)',lambda r,m:f'{r["ciphertext_entropy"]:.4f}'),
                   '', 'Integrity: HMAC-SHA256 (hybrid) versus integrated GCM authentication (AES and post-quantum).']
            if any(m in PQ_METHODS for m in order):
                lines+=['Key protection: sealing the classical settings, or ML-KEM-768 (with X25519 where named)',
                        'locking the file key to a public key. The post-quantum engines encrypt the file itself with',
                        'AES-256-GCM, so their encrypt and decrypt times match AES; their extra cost is the key step',
                        'and a larger package.']
            else:
                lines.append('Post-quantum engines are not available on this install, so they were not measured.')
            lines.append('Entropy is descriptive, NOT a proof of security. The classical hybrid is not secure.')
            self._write_text(self.compare_result,'\n'.join(lines))
            self._draw_comparison(results)
            for method,r in results.items():
                for obs in r['observations']:
                    self.records.append(log_entry('benchmark-encrypt',method,size,
                        {'cipher_ms':obs['encrypt_ms'],'auth_ms':obs['hmac_generate_ms']},
                        details='in-memory processing'))
                    self.records.append(log_entry('benchmark-decrypt',method,size,
                        {'cipher_ms':obs['decrypt_ms'],'auth_ms':obs['hmac_verify_ms']},
                        details='in-memory processing'))
            self._refresh_reports();self._status('Completed benchmark; comparison graph and CSV records are ready.')
        self._threaded(worker,done)

    def _bench_tick(self,current,total):
        self.bench_progress.configure(value=100*current/total)
        self.bench_text.configure(text=f'Completed {current} of {total} encryption/decryption pairs.')

    def _draw_comparison(self,res):
        for child in self.chart_area.winfo_children():child.destroy()
        fig=Figure(figsize=(8.4,3),dpi=100,facecolor=BG)
        ax=fig.add_subplot(111)
        ax.set_facecolor(BG)
        order=[m for m in BENCH_LABELS if m in res]
        names=[BENCH_LABELS[m][1] for m in order]
        rows=[res[m] for m in order]
        x=list(range(len(order)))
        # Each bar is the whole job: the cipher plus protecting or unlocking its key.
        # The classical hybrid is hundreds of times slower than the rest, so the
        # axis is logarithmic; on a linear axis every other bar would vanish.
        encrypt=[max(r['encrypt_median_ms']+r['key_wrap_median_ms'],1e-4) for r in rows]
        decrypt=[max(r['decrypt_median_ms']+r['key_unlock_median_ms'],1e-4) for r in rows]
        ax.bar([t-.18 for t in x],encrypt,width=.34,color=ACCENT,label='Encryption + key protection')
        ax.bar([t+.18 for t in x],decrypt,width=.34,color=SUCCESS,label='Decryption + key unlocking')
        ax.set_yscale('log')
        ax.set_xticks(x,names,color=FG)
        ax.set_ylabel('Median ms (log scale)',color=FG)
        ax.tick_params(colors=MUTED)
        for spine in ax.spines.values():spine.set_color(BORDER)
        ax.grid(axis='y',color=BORDER,alpha=.7)
        ax.set_axisbelow(True)
        ax.legend(facecolor=PANEL,edgecolor=BORDER,labelcolor=FG)
        fig.tight_layout()
        canvas=FigureCanvasTkAgg(fig,master=self.chart_area)
        canvas.draw();canvas.get_tk_widget().pack(fill='both',expand=True)

    def _build_attack(self):
        p=self._page('Attack Laboratory','Cryptanalysis & Key Recovery',
            'For authorized test ciphertext only. Attack results are unverified candidates unless a known original file is supplied.')
        f=ttk.LabelFrame(p,text='01   ATTACK CONFIGURATION')
        f.pack(fill='x',pady=(0,10));f.columnconfigure(0,weight=1)
        self._picker(f,'Ciphertext text file OR .cshare package',self.attack_file,0,'package')
        ttk.Label(f,text='Cipher type').grid(row=2,column=0,sticky='w',pady=(8,4))
        ttk.Combobox(f,textvariable=self.attack_mode,values=(CAESAR,VIGENERE,HYBRID),
                     state='readonly').grid(row=3,column=0,sticky='ew')
        self._picker(f,'Optional original plaintext (for verified recovery score)',self.attack_baseline,4)
        line=ttk.Frame(f);line.grid(row=6,column=0,columnspan=2,sticky='ew',pady=(10,5))
        ttk.Label(line,text='Time budget (seconds)').pack(side='left')
        ttk.Combobox(line,textvariable=self.attack_budget,values=['3','6','10','20','40'],
                     state='readonly',width=5).pack(side='left',padx=(7,18))
        ttk.Label(line,text='Max Vigenère key length').pack(side='left')
        ttk.Combobox(line,textvariable=self.attack_length,values=['6','8','12','16'],
                     state='readonly',width=5).pack(side='left',padx=7)
        ttk.Label(f,text='Hybrid candidate transposition keys (comma-separated; small, bounded search)').grid(
            row=7,column=0,sticky='w',pady=(8,4))
        ttk.Entry(f,textvariable=self.trans_candidates).grid(row=8,column=0,sticky='ew',pady=(0,7))
        bar=ttk.Frame(f);bar.grid(row=9,column=0,sticky='w',pady=8)
        ttk.Button(bar,text='Run Attack',style='Accent.TButton',command=self._attack).pack(side='left',padx=(0,10))
        ttk.Button(bar,text='Cancel Attack',command=self.cancel_event.set).pack(side='left',padx=(0,10))
        ttk.Button(bar,text='Plot A–Z Frequencies',command=self._show_frequencies).pack(side='left')
        r=ttk.LabelFrame(p,text='02   CANDIDATE KEY & PLAINTEXT ANALYSIS')
        r.pack(fill='both',expand=True)
        self.attack_result=self._text(r,16);self.attack_result.pack(fill='both',expand=True)
        self._write_text(self.attack_result,
            'Caesar: try all 26 shifts.\nVigenère: estimate lengths and rank key candidates.\n'
            'Hybrid: invert only explicitly supplied transposition candidates, then recover '
            'an EFFECTIVE Vigenère key (not necessarily the original Caesar and Vigenère keys).')
        self.attack_chart_area=ttk.Frame(p)
        self.attack_chart_area.pack(fill='x',pady=(6,0))

    def _attack(self):
        path=self.attack_file.get().strip()
        if not path: messagebox.showwarning('Choose ciphertext','Select a raw text file or CipherShare package.');return
        method=self.attack_mode.get()
        try:
            if path.lower().endswith(('.cshare', '.cshare.txt')):
                package=load_package(path)
                actual=get_package_method(package)
                if actual in MODERN_METHODS:
                    raise CipherShareError('AES-GCM does not support these classical frequency attacks.')
                if actual!=method:
                    raise CipherShareError(f'Package uses {actual}. Select the matching attack cipher.')
                ciphertext=get_ciphertext(package)
            else:
                ciphertext=read_text_file(path).decode('utf-8')
            baseline=(read_text_file(self.attack_baseline.get()).decode('utf-8')
                      if self.attack_baseline.get().strip() else None)
            budget=int(self.attack_budget.get());length=int(self.attack_length.get())
            transpose=self.trans_candidates.get().split(',')
        except Exception as ex:
            self._on_error(str(ex));return
        def worker():
            return attack(ciphertext,method,baseline=baseline,
                transpose_candidates=transpose,max_key_len=length,budget_seconds=budget,
                stop_event=self.cancel_event)
        def done(result):
            lines=[f'ATTACK TYPE: {method}',f'Status: {result["status"]}',
                f'Candidates evaluated: {result["attempts"]}',
                f'Elapsed: {result["seconds"]:.4f} s (budget {budget}s)',
                f'Cancelled: {result["cancelled"]} | Timed out: {result["timed_out"]}',
                f'Input Index of Coincidence: {index_of_coincidence(ciphertext):.5f}',
                'IMPORTANT: A readable candidate alone does not prove key recovery.',
                'Ciphertext A–Z percentages: '+', '.join(f'{char}:{entry["percent"]:.1f}%'
                                     for char,entry in letter_distribution(ciphertext).items()),'']
            if result['key_lengths']:
                lines.append('Estimated length / IoC: '+', '.join(f'{k}: {ioc:.4f}' for k,ioc in result['key_lengths'][:8]))
            for i,c in enumerate(result['candidates'][:5],1):
                lines.extend(['',f'Candidate {i}: {c["key"]}',f'Language score (lower better): {c["score"]:.3f}',
                              f'Preview: {c["plain"][:450]}'])
            if not result['candidates']:
                lines.append('No candidates generated within the configured budget.')
            self._write_text(self.attack_result,'\n'.join(lines))
            self.records.append(log_entry('cryptanalysis',method,len(ciphertext.encode('utf-8')),
                {'total_ms':result['seconds']*1000},outcome=result['status'],
                details='bounded authorized classical attack',attempts=result['attempts'],budget_seconds=budget))
            self._refresh_reports();self._status('Attack finished. Inspect candidate keys and outcomes.')
        self._threaded(worker,done)

    def _show_frequencies(self):
        path=self.attack_file.get().strip()
        if not path:
            messagebox.showwarning('Choose ciphertext','Select ciphertext or a .cshare package first.')
            return
        try:
            if path.lower().endswith(('.cshare', '.cshare.txt')):
                ciphertext=get_ciphertext(load_package(path))
            else:
                ciphertext=read_text_file(path).decode('utf-8')
            original=(read_text_file(self.attack_baseline.get()).decode('utf-8')
                if self.attack_baseline.get().strip() else None)
        except Exception as ex:
            self._on_error(str(ex));return
        for child in self.attack_chart_area.winfo_children():child.destroy()
        fig=Figure(figsize=(8.8,2.7),dpi=100,facecolor=BG)
        ax=fig.add_subplot(111)
        ax.set_facecolor(BG)
        cdist=letter_distribution(ciphertext)
        values=[cdist[c]['percent'] for c in 'ABCDEFGHIJKLMNOPQRSTUVWXYZ']
        positions=list(range(26))
        if original is None:
            ax.bar(positions,values,color=ACCENT,width=.78,label='Ciphertext')
        else:
            baseline=letter_distribution(original)
            ax.bar([i-.19 for i in positions],[baseline[c]['percent'] for c in 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'],
                   width=.38,color=SUCCESS,label='Original plaintext')
            ax.bar([i+.19 for i in positions],values,width=.38,color=ACCENT,label='Ciphertext')
        ax.set_xticks(positions,list('ABCDEFGHIJKLMNOPQRSTUVWXYZ'),color=FG,fontsize=8)
        ax.set_ylabel('A–Z frequency (%)',color=FG)
        ax.tick_params(colors=MUTED)
        for spine in ax.spines.values():spine.set_color(BORDER)
        ax.grid(axis='y',color=BORDER,alpha=.5);ax.set_axisbelow(True)
        ax.legend(facecolor=PANEL,edgecolor=BORDER,labelcolor=FG,fontsize=8)
        fig.tight_layout()
        canvas=FigureCanvasTkAgg(fig,master=self.attack_chart_area)
        canvas.draw();canvas.get_tk_widget().pack(fill='both',expand=True)
        self._status('Displayed letter frequencies. Transposition preserves letter counts.')

    def _build_integrity(self):
        p=self._page('Integrity Lab','File Tampering & Integrity Verification',
            'Create a modified TEST COPY and prove that altered ciphertext, tag or protected metadata is rejected.')
        f=ttk.LabelFrame(p,text='01   PACKAGE & VERIFICATION KEY')
        f.pack(fill='x',pady=(0,10));f.columnconfigure(0,weight=1)
        self._picker(f,'CipherShare package',self.integrity_file,0,'package')
        ttk.Label(f,text='Use the keys already entered in Receive & Decrypt.').grid(
            row=2,column=0,sticky='w',pady=(8,0))
        ttk.Label(f,text='Tamper test').grid(row=3,column=0,sticky='w',pady=(10,4))
        ttk.Combobox(f,textvariable=self.integrity_target,values=('ciphertext','tag','header','kem'),
                     state='readonly').grid(row=4,column=0,sticky='ew')
        ttk.Label(f,text='"kem" alters the ML-KEM ciphertext and applies to post-quantum packages only.',
                  style='Muted.TLabel').grid(row=5,column=0,sticky='w',pady=(4,0))
        bar=ttk.Frame(f);bar.grid(row=6,column=0,sticky='w',pady=12)
        ttk.Button(bar,text='Run Genuine vs Tampered Test',style='Accent.TButton',
                   command=self._integrity).pack(side='left',padx=(0,12))
        ttk.Button(bar,text='Use Last Encrypted Package',command=self._use_last).pack(side='left')
        r=ttk.LabelFrame(p,text='02   TEST RESULTS')
        r.pack(fill='both',expand=True)
        self.integrity_result=self._text(r,15);self.integrity_result.pack(fill='both',expand=True)
        self._write_text(self.integrity_result,'Select a package and test what happens when one protected field is changed.')

    def _use_last(self):
        if self.encrypted_path: self.integrity_file.set(self.encrypted_path)
        else: messagebox.showinfo('No package','Encrypt a file first.')

    def _integrity(self):
        path=self.integrity_file.get().strip()
        if not path: messagebox.showwarning('Package required','Choose an encrypted package.');return
        try: package=load_package(path)
        except Exception as ex:self._on_error(str(ex));return
        opts=self._get_receive_options()
        target=self.integrity_target.get()
        post_quantum=get_package_method(package) in PQ_METHODS
        private_source=self._private_key_source()
        def worker():
            keys={'hmac_key':opts['hmac_key'],'aes_key':opts['aes_key']}
            if post_quantum:
                keys['private_key']=unlock_private_key(*private_source)
            authentic_ms=verify_only(package,**keys)
            tampered=make_tampered_copy(package,target)
            try:
                verify_only(tampered,**keys)
                rejected=False
            except CipherShareError:
                rejected=True
            return authentic_ms,rejected,tampered
        def done(result):
            ms,rejected,tampered=result
            method=get_package_method(package)
            self._write_text(self.integrity_result,
                f'ORIGINAL PACKAGE: PASS ✓\nAlgorithm: {method}\nVerification: {ms:.5f} ms\n\n'
                f'TAMPERED COPY: {"REJECTED ✓" if rejected else "UNEXPECTEDLY ACCEPTED ✗"}\n'
                f'Changed field: {target}\n'
                'No modified file was written to disk. To save the damaged test package, use the dialog below.\n\n'
                'HMAC authenticates protected data with an independent key.\n'
                'AES-GCM verifies ciphertext and associated metadata with its built-in authentication tag.\n'
                'Post-quantum packages: an altered ML-KEM ciphertext yields a different secret, so the file key '
                'cannot be unlocked; every other field is covered by the AES-GCM tag.')
            self.records.append(log_entry('tamper-test',method,package['header']['original_bytes'],
                {'auth_ms':ms},outcome='PASS' if rejected else 'FAIL',details=f'tamper field={target}'))
            self._refresh_reports();self._status('Tamper test completed: '+('altered package rejected.' if rejected else 'WARNING: not rejected.'),not rejected)
            if messagebox.askyesno('Save tampered test copy?','Save the intentionally damaged package as a NEW file for a receiver-side demo?'):
                output=self._output_path('tampered_test.cshare','.cshare','CipherShare package')
                if output:
                    try:
                        save_package(output,tampered)
                        self._status('Saved test copy to '+output)
                    except Exception as ex:self._on_error(str(ex))
        self._threaded(worker,done)

    def _build_reports(self):
        p=self._page('Reports & Results','Experiment Records & CSV Export',
            'Review all session measurements and export spreadsheet-safe data. No secret keys are written to CSV.')
        toolbar=ttk.Frame(p);toolbar.pack(fill='x',pady=(0,12))
        ttk.Button(toolbar,text='Export Experiment CSV',style='Accent.TButton',
                   command=self._export).pack(side='left',padx=(0,12))
        ttk.Button(toolbar,text='Refresh',command=self._refresh_reports).pack(side='left')
        ttk.Label(toolbar,text='Session-only records; restart clears the in-memory log.',
                  style='Muted.TLabel').pack(side='right')
        columns=('timestamp','action','algorithm','size','cipher','auth','status')
        self.report_tree=ttk.Treeview(p,columns=columns,show='headings',height=19)
        for column,label,width in [('timestamp','UTC timestamp',165),('action','Action',120),
            ('algorithm','Algorithm',130),('size','Bytes',85),('cipher','Cipher ms',90),
            ('auth','Auth ms',80),('status','Outcome',220)]:
            self.report_tree.heading(column,text=label)
            self.report_tree.column(column,width=width,stretch=True,anchor='w')
        self.report_tree.pack(fill='both',expand=True)
        ttk.Label(p,text='Success/timeout labels are based on controlled experiments. AES classical key-recovery is not supported.',
                  style='Muted.TLabel').pack(anchor='w',pady=9)

    def _refresh_reports(self):
        if not hasattr(self,'report_tree'):return
        tree=self.report_tree
        for row in tree.get_children():tree.delete(row)
        for item in self.records[-300:]:
            tree.insert('','end',values=(item.get('timestamp_utc',''),item.get('action',''),
                item.get('algorithm',''),item.get('file_bytes',''),item.get('cipher_ms',''),
                item.get('auth_ms',''),item.get('outcome','')))

    def _export(self):
        if not self.records:
            messagebox.showinfo('No results','Run encryption, benchmarks, tampering or attack tests first.');return
        path=self._output_path('ciphershare_experiments.csv','.csv','CSV spreadsheet')
        if not path:return
        try:
            write_csv(path,self.records)
        except Exception as ex:self._on_error(str(ex));return
        self._status('Exported '+str(len(self.records))+' records to '+path)
        messagebox.showinfo('Report exported',f'Saved {len(self.records)} records to:\n{path}\n\nSecret keys are excluded.')


if __name__ == "__main__":
    CipherShareApp().mainloop()
