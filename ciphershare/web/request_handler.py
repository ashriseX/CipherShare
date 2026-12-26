"""Answers one HTTP request from the page."""
import hmac
import json
import sys
import traceback
from http.server import BaseHTTPRequestHandler
from urllib.parse import urlsplit

from ..errors import CipherShareError


class RequestHandler(BaseHTTPRequestHandler):
    """Serves the interface files and the JSON API to the local page only.

    Every request must name this server in its Host header (which stops a
    website from reaching it through DNS tricks) and must not come from another
    site. API calls additionally need the token that only the served page
    knows. Nothing about a request is logged.
    """

    server_version = 'CipherShare'
    sys_version = ''
    protocol_version = 'HTTP/1.1'
    timeout = 120                        # an idle or stalled connection is dropped
    TOKEN_HEADER = 'X-CipherShare-Token'
    MAX_BODY_BYTES = 32 * 1024 * 1024    # a 20 MiB package plus the request around it
    API_PREFIX = '/api/'
    SECURITY_HEADERS = (
        ('Content-Security-Policy',
         "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; "
         "connect-src 'self'; font-src 'self'; base-uri 'none'; form-action 'none'; "
         "frame-ancestors 'none'"),
        ('X-Content-Type-Options', 'nosniff'),
        ('Referrer-Policy', 'no-referrer'),
        ('Cross-Origin-Opener-Policy', 'same-origin'),
        ('Cross-Origin-Resource-Policy', 'same-origin'),
        ('Cache-Control', 'no-store'),
    )

    def log_message(self, format, *args):
        pass

    # ------------------------------------------------------------ replies
    def _send(self, status: int, body: bytes, content_type: str):
        self.send_response(status)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(body)))
        for name, value in self.SECURITY_HEADERS:
            self.send_header(name, value)
        if self.close_connection:
            self.send_header('Connection', 'close')
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status: int, value):
        self._send(status, json.dumps(value, ensure_ascii=False, allow_nan=False).encode('utf-8'),
                   'application/json; charset=utf-8')

    def _refuse(self, status: int, message: str):
        self.close_connection = True     # the request body, if any, was not read
        self._json(status, {'error': message})

    # ------------------------------------------------------------ checks
    def _from_this_page(self) -> bool:
        if self.headers.get('Host', '') not in self.server.allowed_hosts:
            return False
        origin = self.headers.get('Origin')
        if origin is not None and origin not in self.server.allowed_origins:
            return False
        return self.headers.get('Sec-Fetch-Site', 'same-origin') in ('same-origin', 'none')

    def _has_token(self) -> bool:
        given = self.headers.get(self.TOKEN_HEADER, '')
        return hmac.compare_digest(given.encode('utf-8', 'replace'), self.server.token.encode('ascii'))

    # ------------------------------------------------------------ methods
    def do_GET(self):
        if not self._from_this_page():
            return self._refuse(403, 'Open CipherShare from its own window.')
        path = urlsplit(self.path).path
        if path == '/':
            return self._send(200, self.server.static.index(self.server.token), 'text/html; charset=utf-8')
        found = self.server.static.get(path)
        if found is None:
            return self._refuse(404, 'Not found.')
        self._send(200, found[1], found[0])

    def do_POST(self):
        if not self._from_this_page() or not self._has_token():
            return self._refuse(403, 'This request did not come from the CipherShare window.')
        path = urlsplit(self.path).path
        if not path.startswith(self.API_PREFIX):
            return self._refuse(404, 'Not found.')
        name = path[len(self.API_PREFIX):]
        if name == 'presence':
            return self._presence()
        if not self.server.api.has(name):
            return self._refuse(404, 'Unknown request.')
        body = self._read_body()
        if body is None:
            return                       # the request was refused
        try:
            payload = json.loads(body) if body else {}
        except (ValueError, RecursionError):
            return self._json(400, {'error': 'Invalid request.'})
        del body                         # may be large; the parsed form is enough
        self._call_api(name, payload)

    def _read_body(self):
        """The JSON text of an API request. Returns None after refusing a
        request that is not JSON, has no stated length or is too large."""
        content_type = self.headers.get('Content-Type', '').split(';')[0].strip().lower()
        if content_type != 'application/json':
            self._refuse(415, 'Requests must be JSON.')
            return None
        if self.headers.get('Transfer-Encoding'):
            self._refuse(400, 'Unsupported request encoding.')
            return None
        try:
            length = int(self.headers.get('Content-Length', ''))
        except ValueError:
            self._refuse(411, 'Missing request length.')
            return None
        if not 0 <= length <= self.MAX_BODY_BYTES:
            self._refuse(413, 'This is larger than CipherShare accepts.')
            return None
        body = self.rfile.read(length)
        if len(body) != length:
            self._refuse(400, 'Incomplete request.')
            return None
        return body

    def _call_api(self, name: str, payload):
        """Run one API call and send its answer: 200 with the result, 400 with
        a message the user can act on, or 500 for a fault inside the program."""
        try:
            result = self.server.api.call(name, payload)
        except CipherShareError as ex:
            return self._json(400, {'error': str(ex)})
        except Exception as ex:
            # The traceback names code locations only; request content is never printed.
            traceback.print_exception(type(ex), ex, ex.__traceback__, file=sys.stderr)
            return self._json(500, {'error': f'Unexpected problem inside CipherShare ({type(ex).__name__}).'})
        try:
            self._json(200, result)
        except ValueError:
            self._json(500, {'error': 'Unexpected problem inside CipherShare (unsendable result).'})

    def _method_not_allowed(self):
        self._refuse(405, 'Method not allowed.')

    # Only GET and POST are answered.
    do_HEAD = _method_not_allowed
    do_PUT = _method_not_allowed
    do_DELETE = _method_not_allowed
    do_PATCH = _method_not_allowed
    do_OPTIONS = _method_not_allowed

    def _presence(self):
        """Held open for as long as the page lives; closing the window ends it."""
        self.close_connection = True
        self.send_response(200)
        self.send_header('Content-Type', 'text/plain; charset=utf-8')
        for name, value in self.SECURITY_HEADERS:
            self.send_header(name, value)
        self.send_header('Connection', 'close')
        self.end_headers()
        presence = self.server.presence
        presence.enter()
        try:
            while not self.server.stopping.is_set():
                self.wfile.write(b'.\n')
                self.wfile.flush()
                self.server.stopping.wait(1.0)
        except OSError:
            pass                          # the page is gone
        finally:
            presence.leave()
