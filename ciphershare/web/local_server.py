"""The web server behind the interface."""
import secrets
import threading

from .api import Api
from .loopback_http_server import LoopbackHttpServer
from .presence import Presence
from .request_handler import RequestHandler
from .static_files import StaticFiles


class LocalServer:
    """Listens on this computer only (127.0.0.1) and creates a fresh random
    token on every run, which the page must present with each API call."""

    HOST = '127.0.0.1'

    def __init__(self, api: Api, presence: Presence = None, static: StaticFiles = None, port: int = 0):
        self.token = secrets.token_urlsafe(32)
        self.presence = presence or Presence()
        self._httpd = self._bind(port)
        self.port = self._httpd.server_address[1]
        httpd = self._httpd
        httpd.token = self.token
        httpd.api = api
        httpd.static = static or StaticFiles()
        httpd.presence = self.presence
        httpd.stopping = threading.Event()
        httpd.allowed_hosts = frozenset({f'{self.HOST}:{self.port}', f'localhost:{self.port}'})
        httpd.allowed_origins = frozenset({f'http://{self.HOST}:{self.port}',
                                           f'http://localhost:{self.port}'})
        self._thread = None

    @classmethod
    def _bind(cls, port: int) -> LoopbackHttpServer:
        """The preferred port when it is free, otherwise any free one."""
        if port:
            try:
                return LoopbackHttpServer((cls.HOST, port), RequestHandler)
            except OSError:
                pass
        return LoopbackHttpServer((cls.HOST, 0), RequestHandler)

    @property
    def url(self) -> str:
        return f'http://{self.HOST}:{self.port}/'

    def start(self):
        self._thread = threading.Thread(target=self._httpd.serve_forever, name='ciphershare-http',
                                        daemon=True)
        self._thread.start()

    def stop(self):
        self._httpd.stopping.set()
        if self._thread:
            self._httpd.shutdown()
            self._thread.join(timeout=5)
        self._httpd.server_close()
