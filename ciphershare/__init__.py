"""CipherShare: encrypt a file, share the package, open it on the other side.

    ciphers/     classical teaching ciphers
    keys/        shared keys, post-quantum key pairs, key files, the key store
    packages/    the .cshare package format and its validation
    engines/     one class per encryption engine
    analysis/    attack laboratory, benchmark, tamper test
    reporting/   the session's activity log
    sharing/     WhatsApp link and the Windows share window
    web/         the local server and the browser interface
"""
from .algorithm import Algorithm
from .errors import CipherShareError
from .limits import Limits

__version__ = '3.1.0'
__all__ = ['Algorithm', 'CipherShareError', 'Limits', '__version__']
