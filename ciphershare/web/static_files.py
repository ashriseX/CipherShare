"""The files of the browser interface."""
from pathlib import Path


class StaticFiles:
    """Serves only the files that were in the interface folder at start-up, by
    exact name. A request can therefore never reach another file on the disk,
    whatever its path contains."""

    TYPES = {'.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8',
             '.js': 'text/javascript; charset=utf-8', '.svg': 'image/svg+xml',
             '.png': 'image/png', '.ico': 'image/x-icon'}
    INDEX = 'index.html'
    TOKEN_PLACEHOLDER = '{{token}}'

    def __init__(self, folder=None):
        self.folder = Path(folder) if folder else Path(__file__).parent / 'static'
        self._files = {}
        for path in self.folder.rglob('*'):
            if path.is_file() and path.suffix in self.TYPES and path.name != self.INDEX:
                self._files['/' + path.relative_to(self.folder).as_posix()] = path

    def paths(self) -> list:
        return sorted(self._files)

    def get(self, url_path):
        """(content type, bytes) of a file of the interface, or None."""
        path = self._files.get(url_path)
        if path is None:
            return None
        try:
            return self.TYPES[path.suffix], path.read_bytes()
        except OSError:
            return None

    def index(self, token: str) -> bytes:
        """The page itself, carrying this run's API token."""
        html = (self.folder / self.INDEX).read_text(encoding='utf-8')
        return html.replace(self.TOKEN_PLACEHOLDER, token).encode('utf-8')
