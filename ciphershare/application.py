"""Starts CipherShare and keeps it running until its window is closed."""
import argparse
import os
import signal
import sys
import threading
from pathlib import Path

from . import __version__
from .inspection.defender_scanner import DefenderScanner
from .keys.key_store import KeyStore
from .keys.post_quantum_support import PostQuantumSupport
from .sharing.share_host import ShareHost
from .web.api import Api
from .web.browser_launcher import BrowserLauncher
from .web.local_server import LocalServer
from .web.presence import Presence
from .web.services import Services


class Application:
    """Wires the parts together: key store, engines, the local server, the
    window, and the helper that opens the Windows share window."""

    PREFERRED_PORT = 47821            # stays the same between runs so the page remembers its theme
    DATA_FOLDER_VARIABLE = 'CIPHERSHARE_HOME'

    def __init__(self, data_folder=None, port=None, open_window=True, antivirus=True):
        self.data_folder = Path(data_folder or os.environ.get(self.DATA_FOLDER_VARIABLE)
                                or Path.home() / 'CipherShare')
        self.open_window = open_window
        self.stop_event = threading.Event()
        self.share_host = ShareHost()
        self.services = Services(key_store=KeyStore(self.data_folder), share_host=self.share_host,
                                 antivirus=DefenderScanner(enabled=antivirus))
        # Without a window of its own (--no-window) the server runs until it is stopped.
        presence = Presence(on_empty=self.stop_event.set if open_window else None)
        self.server = LocalServer(Api(self.services), presence,
                                  port=self.PREFERRED_PORT if port is None else port)

    @staticmethod
    def say(text):
        if sys.stdout is not None:      # there is no console under pythonw
            print(text, flush=True)

    def _on_ctrl_c(self, signal_number, frame):
        """Ctrl+C in the console asks the program to stop."""
        self.stop_event.set()

    def run(self) -> int:
        try:
            signal.signal(signal.SIGINT, self._on_ctrl_c)
        except ValueError:
            pass                        # not the main thread
        self.server.start()
        self.say(f'CipherShare {__version__} is running at {self.server.url}')
        self.say(f'Keys are kept in {self.data_folder}')
        if not PostQuantumSupport.available:
            self.say('Note: this Python has no ML-KEM, so the post-quantum engines are switched off.')
        if self.open_window:
            how = BrowserLauncher().open(self.server.url)
            self.say(f'Opened in {how}. Closing that window stops CipherShare.' if how
                     else f'Could not open a browser. Open {self.server.url} yourself.')
        else:
            self.say('Press Ctrl+C to stop.')
        try:
            self.share_host.run(self.stop_event)       # blocks until the window is closed
        except KeyboardInterrupt:
            pass
        finally:
            self.services.jobs.cancel_all()
            self.server.stop()
        return 0

    @classmethod
    def main(cls, argv=None) -> int:
        parser = argparse.ArgumentParser(prog='ciphershare',
                                         description='Encrypt a file, share the package, open it on the other side.')
        parser.add_argument('--port', type=int, default=None,
                            help=f'port to listen on (default {cls.PREFERRED_PORT}, or a free one)')
        parser.add_argument('--data-dir', default=None,
                            help='folder for key files (default: CipherShare in your user folder)')
        parser.add_argument('--no-window', action='store_true',
                            help='do not open a window; keep serving until Ctrl+C')
        parser.add_argument('--no-antivirus', action='store_true',
                            help='do not ask Microsoft Defender about scanned files')
        parser.add_argument('--version', action='version', version=f'CipherShare {__version__}')
        options = parser.parse_args(argv)
        if options.port is not None and not 0 <= options.port <= 65535:
            parser.error('--port must be between 0 and 65535')
        return cls(options.data_dir, options.port, not options.no_window, not options.no_antivirus).run()
