"""Temporary copies of files offered through the share window."""
from pathlib import Path
import shutil
import tempfile
import time

from ..filename import FileName


class ShareFolder:
    """The share window takes a folder listing, so each shared file sits alone
    in its own temporary folder.

    A copy made moments before the program closes is left in place, because
    WhatsApp may still be reading it; it is removed the next time the program
    starts or exits. The copies are encrypted packages and public keys, so
    nothing secret waits in the temporary folder.
    """

    PREFIX = 'CipherShare-share-'
    KEEP_SECONDS = 600

    @classmethod
    def place(cls, name: str, data: bytes) -> Path:
        """Write ``data`` as ``name`` in a new folder and return the folder."""
        folder = Path(tempfile.mkdtemp(prefix=cls.PREFIX))
        (folder / FileName.safe(name, 'shared-file')).write_bytes(data)
        return folder

    @classmethod
    def remove_old(cls, keep_seconds: float = None):
        cutoff = time.time() - (cls.KEEP_SECONDS if keep_seconds is None else keep_seconds)
        try:
            folders = list(Path(tempfile.gettempdir()).glob(cls.PREFIX + '*'))
        except OSError:
            return
        for folder in folders:
            try:
                if folder.is_dir() and folder.stat().st_mtime < cutoff:
                    shutil.rmtree(folder, ignore_errors=True)
            except OSError:
                pass
