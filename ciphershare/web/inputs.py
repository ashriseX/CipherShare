"""Reading the fields of an API request."""
import base64
import binascii

from ..errors import CipherShareError
from ..limits import Limits


class Inputs:
    """The JSON body of one request. Every value is checked for type and size
    before any other code sees it."""

    def __init__(self, payload):
        if not isinstance(payload, dict):
            raise CipherShareError('Invalid request.')
        self._payload = payload

    def has(self, name) -> bool:
        return self._payload.get(name) not in (None, '')

    def text(self, name, default=None, limit=4096) -> str:
        value = self._payload.get(name)
        if value is None:
            if default is None:
                raise CipherShareError(f'Missing value: {name}.')
            return default
        if not isinstance(value, str):
            raise CipherShareError(f'Invalid value: {name}.')
        if len(value) > limit:
            raise CipherShareError(f'Value too long: {name}.')
        return value

    def package_text(self, name='package') -> str:
        """The text of a .cshare package."""
        return self.text(name, limit=Limits.MAX_PACKAGE_BYTES)

    def file_bytes(self, name='data', limit=Limits.MAX_FILE_BYTES) -> bytes:
        """File content, sent as base64."""
        value = self.text(name, limit=limit * 4 // 3 + 8)
        try:
            data = base64.b64decode(value.encode('ascii'), validate=True)
        except (ValueError, binascii.Error, UnicodeEncodeError):
            raise CipherShareError('The file did not arrive intact. Please choose it again.') from None
        if len(data) > limit:
            raise CipherShareError(f'File exceeds the {limit // (1024 * 1024)} MiB limit.')
        return data

    def integer(self, name, default=None, low=None, high=None) -> int:
        value = self._payload.get(name, default)
        if type(value) is not int:
            raise CipherShareError(f'Invalid number: {name}.')
        if low is not None and value < low:
            raise CipherShareError(f'Number out of range: {name}.')
        if high is not None and value > high:
            raise CipherShareError(f'Number out of range: {name}.')
        return value

    def boolean(self, name, default=False) -> bool:
        value = self._payload.get(name, default)
        if type(value) is not bool:
            raise CipherShareError(f'Invalid value: {name}.')
        return value

    def choice(self, name, options, default=None):
        value = self._payload.get(name, default)
        if not isinstance(value, str) or value not in options:
            raise CipherShareError(f'Invalid choice: {name}.')
        return value

    def fingerprint(self, name='fingerprint') -> str:
        value = self.text(name, limit=64)
        if len(value) != 64 or any(c not in '0123456789abcdef' for c in value):
            raise CipherShareError('Invalid key fingerprint.')
        return value

    def mapping(self, name):
        """A nested object as Inputs, or None when absent."""
        value = self._payload.get(name)
        if value is None:
            return None
        return Inputs(value)

    def raw(self, name, default=None):
        """A small scalar passed on for the core to validate (for example the Caesar shift)."""
        value = self._payload.get(name, default)
        if isinstance(value, str) and len(value) <= 128:
            return value
        if type(value) is int:
            return value
        raise CipherShareError(f'Invalid value: {name}.')

    def text_list(self, name, max_items=20, limit=128) -> list:
        value = self._payload.get(name, [])
        if not isinstance(value, list) or len(value) > max_items:
            raise CipherShareError(f'Invalid list: {name}.')
        for item in value:
            if not isinstance(item, str) or len(item) > limit:
                raise CipherShareError(f'Invalid list: {name}.')
        return value
