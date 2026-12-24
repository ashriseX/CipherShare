"""The HTTP server class used by LocalServer."""
from http.server import ThreadingHTTPServer


class LoopbackHttpServer(ThreadingHTTPServer):
    """One thread per request, and never a shared port: on Windows the default
    address-reuse option would let another program listen on the same port."""

    daemon_threads = True
    allow_reuse_address = False
    request_queue_size = 32
