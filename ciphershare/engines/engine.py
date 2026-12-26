"""Base class of the encryption engines."""
from abc import ABC, abstractmethod

from ..errors import CipherShareError
from ..limits import Limits
from ..packages.package import Package
from ..packages.package_header import PackageHeader
from ..stopwatch import Stopwatch
from .credentials import Credentials


class Engine(ABC):
    """Turns a file into a package and back.

    ``encrypt``, ``decrypt`` and ``verify`` do the checks every engine shares
    and measure the time; subclasses supply the cryptography in ``_seal``,
    ``_open`` and ``_authenticate``.
    """

    algorithm = ''          # name written into the package header
    label = ''              # short name for tables and charts
    summary = ''            # one line for the engine picker
    any_file_type = False   # False: UTF-8 text files only
    key_kind = ''           # what the user supplies: 'hmac', 'aes' or 'key_pair'
    secure = True           # False for the teaching ciphers

    @property
    def available(self) -> bool:
        """Whether this install can run the engine."""
        return True

    # ------------------------------------------------------------ public
    def encrypt(self, data: bytes, filename='message.txt', credentials: Credentials = None):
        """Return (Package, timings in milliseconds)."""
        credentials = credentials or Credentials()
        if not isinstance(data, bytes):
            raise CipherShareError('Input must be file bytes.')
        if len(data) > Limits.MAX_FILE_BYTES:
            raise CipherShareError('File exceeds 8 MiB limit for the educational application.')
        if not self.any_file_type:
            self._require_text(data, 'File must contain valid UTF-8 text.')
        total = Stopwatch()
        header = PackageHeader.create(self.algorithm, filename, data)
        metrics = {'caesar_ms': 0.0, 'vigenere_ms': 0.0, 'transposition_ms': 0.0,
                   'cipher_ms': 0.0, 'auth_ms': 0.0, 'total_ms': 0.0}
        document = self._seal(data, header, metrics, credentials)
        metrics['total_ms'] = total.elapsed_ms()
        return Package(document), metrics

    def decrypt(self, package, credentials: Credentials = None):
        """Return (original bytes, timings). Raises unless the package is authentic."""
        credentials = credentials or Credentials()
        package = self._own_package(package)
        metrics = {'cipher_ms': 0.0, 'auth_ms': 0.0, 'total_ms': 0.0}
        total = Stopwatch()
        data = self._open(package, metrics, credentials)
        if len(data) != package.original_bytes:
            raise CipherShareError('Recovered size mismatch; no output saved.')
        if package.header['encoding'] == 'utf-8':
            self._require_text(data, 'Recovered file is not valid UTF-8.')
        metrics['total_ms'] = total.elapsed_ms()
        return data, metrics

    def verify(self, package, credentials: Credentials = None) -> float:
        """Authenticate a package without returning its content; milliseconds taken."""
        credentials = credentials or Credentials()
        package = self._own_package(package)
        watch = Stopwatch()
        self._authenticate(package, credentials)
        return watch.elapsed_ms()

    # ------------------------------------------------------------ shared checks
    def _own_package(self, package) -> Package:
        """The validated package, which must have been made by this engine."""
        package = Package.parse(package)
        if package.algorithm != self.algorithm:
            raise CipherShareError(f'Package uses {package.algorithm}, not {self.algorithm}.')
        return package

    @staticmethod
    def _require_text(data: bytes, message: str):
        try:
            data.decode('utf-8')
        except UnicodeDecodeError as ex:
            raise CipherShareError(message) from ex

    # ------------------------------------------------------------ for subclasses
    @abstractmethod
    def _seal(self, data: bytes, header: dict, metrics: dict, credentials: Credentials) -> dict:
        """Encrypt and return the finished package document."""

    @abstractmethod
    def _open(self, package: Package, metrics: dict, credentials: Credentials) -> bytes:
        """Authenticate, decrypt and return the original bytes."""

    @abstractmethod
    def _authenticate(self, package: Package, credentials: Credentials) -> None:
        """Raise CipherShareError unless the package is authentic."""
