"""Keys kept on this computer."""
import json
from pathlib import Path
import re
import threading

from ..codec import Codec
from ..errors import CipherShareError
from ..limits import Limits
from .contact import Contact
from .key_pair import KeyPair
from .private_key_file import PrivateKeyFile
from .public_key import PublicKey
from .public_key_file import PublicKeyFile


class KeyStore:
    """A folder holding the user's own key pairs and their contacts' public keys.

        <folder>/keys/       <name>.cskey  sealed private key  +  <name>.cspub
        <folder>/contacts/   <name>.cspub  other people's public keys
        <folder>/verified.json             fingerprints the user has confirmed

    Private keys are stored only in their passphrase-sealed form. Files that
    cannot be read or do not belong are skipped, never trusted.
    """

    NO_PRIVATE_KEY = 'No private key for this fingerprint is stored on this computer.'

    def __init__(self, folder):
        self.folder = Path(folder)
        self._pairs = self.folder / 'keys'
        self._contacts = self.folder / 'contacts'
        self._verified = self.folder / 'verified.json'
        self._lock = threading.RLock()      # the server answers several requests at once

    # ------------------------------------------------------------ reading the files
    @staticmethod
    def _read(path: Path):
        """The bytes of a key file, or None when it is missing or too large."""
        try:
            if path.stat().st_size > Limits.MAX_KEY_FILE_BYTES:
                return None
            return path.read_bytes()
        except OSError:
            return None

    def _public_files(self, folder: Path) -> list:
        """(path, PublicKey) for every readable public key file in a folder."""
        found = []
        if not folder.is_dir():
            return found
        for path in sorted(folder.glob('*' + PublicKeyFile.EXTENSION)):
            data = self._read(path)
            if data is None:
                continue
            try:
                found.append((path, PublicKeyFile.parse(data)))
            except CipherShareError:
                continue
        return found

    def _own(self) -> list:
        """(public key path, private key path, PublicKey) for each complete key pair."""
        found = []
        for path, public in self._public_files(self._pairs):
            private_path = path.with_suffix(PrivateKeyFile.EXTENSION)
            data = self._read(private_path)
            if data is None:
                continue
            try:
                claimed = PrivateKeyFile.describe(data)['fingerprint']
            except CipherShareError:
                continue
            if claimed == public.fingerprint:     # otherwise the two files do not belong together
                found.append((path, private_path, public))
        return found

    def _verified_set(self) -> set:
        """The fingerprints the user has confirmed with their owners."""
        data = self._read(self._verified)
        if not data:
            return set()
        try:
            values = json.loads(data.decode('utf-8'))
            return {value for value in values if isinstance(value, str)}
        except (ValueError, TypeError):
            return set()

    def _save_verified(self, fingerprints: set):
        self.folder.mkdir(parents=True, exist_ok=True)
        self._verified.write_bytes(Codec.pretty(sorted(fingerprints)))

    # ------------------------------------------------------------ looking keys up
    def key_pairs(self) -> list:
        """Public halves of the user's own key pairs."""
        with self._lock:
            return [public for _, _, public in self._own()]

    def contacts(self) -> list:
        with self._lock:
            verified = self._verified_set()
            return [Contact(public, public.fingerprint in verified)
                    for _, public in self._public_files(self._contacts)]

    def find_public(self, fingerprint):
        """The public key with this fingerprint, own or contact; None if unknown."""
        with self._lock:
            for public in self.key_pairs():
                if public.fingerprint == fingerprint:
                    return public
            for contact in self.contacts():
                if contact.public.fingerprint == fingerprint:
                    return contact.public
        return None

    def is_own(self, fingerprint) -> bool:
        for public in self.key_pairs():
            if public.fingerprint == fingerprint:
                return True
        return False

    def is_verified(self, fingerprint) -> bool:
        """Own keys are trusted; a contact's key only once its fingerprint was confirmed."""
        with self._lock:
            return self.is_own(fingerprint) or fingerprint in self._verified_set()

    def private_document(self, fingerprint) -> bytes:
        """The sealed private key file of one of the user's key pairs."""
        with self._lock:
            for _, private_path, public in self._own():
                if public.fingerprint == fingerprint:
                    data = self._read(private_path)
                    if data is not None:
                        return data
        raise CipherShareError(self.NO_PRIVATE_KEY)

    def unlock(self, fingerprint, passphrase) -> KeyPair:
        return PrivateKeyFile.open(self.private_document(fingerprint), passphrase)

    # ------------------------------------------------------------ adding keys
    @staticmethod
    def _stem(public: PublicKey) -> str:
        """File name for a key: the owner's name and the start of the fingerprint."""
        name = re.sub(r'[^A-Za-z0-9]+', '_', public.owner).strip('_')[:30] or 'key'
        return f'{name}_{public.fingerprint[:12]}'

    @staticmethod
    def _write_new(path: Path, data: bytes):
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            with open(path, 'xb') as file:     # 'x': never overwrite a key file
                file.write(data)
        except FileExistsError:
            raise CipherShareError(f'A key file named {path.name} already exists.') from None
        except OSError as ex:
            raise CipherShareError(f'Could not save the key file: {ex.strerror or ex}') from ex

    def _store_pair(self, public: PublicKey, private_bytes: bytes) -> PublicKey:
        with self._lock:
            if self.is_own(public.fingerprint):
                raise CipherShareError('This key pair is already saved on this computer.')
            base = self._pairs / self._stem(public)
            self._write_new(base.with_suffix(PrivateKeyFile.EXTENSION), private_bytes)
            self._write_new(base.with_suffix(PublicKeyFile.EXTENSION), PublicKeyFile.to_bytes(public))
        return public

    def add_key_pair(self, key_pair: KeyPair, passphrase) -> PublicKey:
        """Seal a new key pair under a passphrase and save it."""
        return self._store_pair(key_pair.public, PrivateKeyFile.to_bytes(key_pair, passphrase))

    def import_key_pair(self, private_source, passphrase) -> PublicKey:
        """Add an existing .cskey file. The passphrase proves the file opens and
        yields the public half; the sealed file itself is stored unchanged."""
        key_pair = PrivateKeyFile.open(private_source, passphrase)
        if isinstance(private_source, str):
            private_source = private_source.encode('utf-8')
        if not isinstance(private_source, bytes):
            private_source = Codec.pretty(private_source)
        return self._store_pair(key_pair.public, private_source)

    def add_contact(self, public: PublicKey) -> Contact:
        with self._lock:
            for contact in self.contacts():
                if contact.public.fingerprint == public.fingerprint:
                    return contact      # already saved
            path = (self._contacts / self._stem(public)).with_suffix(PublicKeyFile.EXTENSION)
            self._write_new(path, PublicKeyFile.to_bytes(public))
            return Contact(public, False)

    def set_verified(self, fingerprint, verified: bool):
        with self._lock:
            if not self._is_contact(fingerprint):
                raise CipherShareError('Unknown contact.')
            fingerprints = self._verified_set()
            if verified:
                fingerprints.add(fingerprint)
            else:
                fingerprints.discard(fingerprint)
            self._save_verified(fingerprints)

    def _is_contact(self, fingerprint) -> bool:
        for _, public in self._public_files(self._contacts):
            if public.fingerprint == fingerprint:
                return True
        return False

    # ------------------------------------------------------------ removing keys
    def remove_contact(self, fingerprint):
        with self._lock:
            removed = False
            for path, public in self._public_files(self._contacts):
                if public.fingerprint == fingerprint:
                    path.unlink(missing_ok=True)
                    removed = True
            if not removed:
                raise CipherShareError('Unknown contact.')
            fingerprints = self._verified_set()
            if fingerprint in fingerprints:
                fingerprints.discard(fingerprint)
                self._save_verified(fingerprints)

    def remove_key_pair(self, fingerprint):
        """Delete a key pair for good. Files locked to it can then never be opened."""
        with self._lock:
            for path, private_path, public in self._own():
                if public.fingerprint == fingerprint:
                    private_path.unlink(missing_ok=True)
                    path.unlink(missing_ok=True)
                    return
        raise CipherShareError(self.NO_PRIVATE_KEY)
