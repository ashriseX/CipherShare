"""File names that are safe to save under."""
from pathlib import Path
import re


class FileName:
    """A name taken from a package or typed by a user is never used as a path."""

    @staticmethod
    def safe(name, default: str = 'recovered.txt') -> str:
        """Base name only, with characters Windows forbids replaced."""
        name = Path(str(name)).name
        if not name or name in ('.', '..'):
            return default
        return re.sub(r'[\\/:*?"<>|\x00-\x1f]', '_', name)
