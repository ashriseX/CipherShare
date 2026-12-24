"""Text encodings used inside packages and key files."""
import base64
import binascii
import json

from .errors import CipherShareError


class Codec:
    """Base64 and canonical JSON, the two encodings every file format here uses."""

    @staticmethod
    def b64(data: bytes) -> str:
        return base64.b64encode(data).decode('ascii')

    @staticmethod
    def unb64(value) -> bytes:
        if not isinstance(value, str):
            raise CipherShareError('Invalid base64 field in package.')
        try:
            return base64.b64decode(value, validate=True)
        except (binascii.Error, ValueError) as ex:
            raise CipherShareError('Damaged or invalid base64 data.') from ex

    @staticmethod
    def canonical(obj) -> bytes:
        """One fixed byte form of a JSON value, so both sides authenticate the same bytes."""
        return json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=False,
                          allow_nan=False).encode('utf-8')

    @staticmethod
    def pretty(obj) -> bytes:
        """The readable form written to .cshare, .cspub and .cskey files."""
        return json.dumps(obj, ensure_ascii=False, indent=2).encode('utf-8')
