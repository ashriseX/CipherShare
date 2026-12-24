"""Opens the Windows share window on behalf of the browser interface."""
import atexit
import queue
import sys
import threading
import time

from ..errors import CipherShareError
from .share_folder import ShareFolder


class ShareHost:
    """Runs on the program's main thread and owns a window nobody sees.

    The interface lives in a browser window, which belongs to another program,
    and Windows only lets a program open the share window for a window of its
    own. So CipherShare keeps a 1x1, fully transparent helper window and anchors
    the share window to it. Requests arrive from the web server's threads and
    are carried out here, because the window may only be used by its own thread.

    Windows shows the share window only for the window that is in front, so the
    helper window comes forward for the moment of sharing and hands the front
    back to the browser window once the share window has gone.
    """

    POLL_MS = 40
    SETTLE_SECONDS = 2.0        # how long the share window may take to come up
    FOLLOW_SECONDS = 300        # how long to keep watching for it to go away

    def __init__(self):
        self.supported = sys.platform == 'win32'
        self._tasks = queue.Queue()
        self._root = None
        self._window = None
        self._handle = 0
        self._return_to = 0         # the window that was in front when sharing began
        self._shown_at = 0.0
        self._share_window_seen = False
        self._ready = threading.Event()
        ShareFolder.remove_old()                 # copies left by an earlier run
        atexit.register(ShareFolder.remove_old)

    @property
    def ready(self) -> bool:
        return self._ready.is_set()

    # ------------------------------------------------------------ main thread
    def run(self, stop_event: threading.Event):
        """Serve share requests until ``stop_event`` is set. Call from the main thread."""
        root = self._create_window() if self.supported else None
        if root is None:
            self.supported = False
            while not stop_event.wait(0.25):     # short waits keep Ctrl+C responsive
                pass
            return
        self._root = root

        def poll():
            while True:
                try:
                    task = self._tasks.get_nowait()
                except queue.Empty:
                    break
                task()
            self._hand_front_back()
            if stop_event.is_set():
                root.quit()
            else:
                root.after(self.POLL_MS, poll)

        self._ready.set()
        root.after(self.POLL_MS, poll)
        try:
            root.mainloop()
        finally:
            self._ready.clear()
            try:
                root.destroy()
            except Exception:
                pass

    @staticmethod
    def _create_window():
        try:
            import tkinter
            root = tkinter.Tk()
            root.overrideredirect(True)          # no frame, no taskbar button
            root.attributes('-alpha', 0.0)       # fully transparent
            root.attributes('-topmost', True)
            root.geometry(f'1x1+{root.winfo_screenwidth() // 2}+{root.winfo_screenheight() // 2}')
            root.update()
            return root
        except Exception:
            return None

    def _show(self, name, data, description, anchor):
        from .foreground_window import ForegroundWindow
        from .windows_share_window import WindowsShareWindow
        root = self._root
        x, y = root.winfo_screenwidth() // 2, root.winfo_screenheight() // 2
        try:    # put the share window over the browser window when its position is known
            x = min(max(int(anchor['x']), 0), root.winfo_screenwidth() - 1)
            y = min(max(int(anchor['y']), 0), root.winfo_screenheight() - 1)
        except (TypeError, KeyError, ValueError):
            pass
        root.geometry(f'1x1+{x}+{y}')
        root.update()
        if not self._handle:
            self._handle = int(root.wm_frame(), 16)
        in_front = ForegroundWindow.current()
        if not ForegroundWindow.bring_forward(self._handle):
            raise CipherShareError('Windows did not let CipherShare open the share window. Click inside the '
                                   'CipherShare window and try again, or save the file and attach it yourself.')
        if in_front and in_front != self._handle:
            self._return_to = in_front
        self._shown_at = time.monotonic()
        self._share_window_seen = False
        root.update()
        try:
            folder = ShareFolder.place(name, data)
            if self._window is None:
                self._window = WindowsShareWindow(self._handle)
            self._window.show(str(folder), name, description)
        except BaseException:
            self._hand_front_back(at_once=True)
            raise

    def _hand_front_back(self, at_once=False):
        """Once the share window has gone, put the browser window back in front,
        so the keyboard is not left with a window nobody can see."""
        if not self._return_to:
            return
        from .foreground_window import ForegroundWindow
        if at_once:
            ForegroundWindow.bring_forward(self._return_to)
            self._return_to = 0
            return
        waited = time.monotonic() - self._shown_at
        if ForegroundWindow.current() != self._handle:      # the share window, or another program
            self._share_window_seen = True
            if waited > self.FOLLOW_SECONDS:
                self._return_to = 0
            return
        if self._share_window_seen or waited > self.SETTLE_SECONDS:
            ForegroundWindow.bring_forward(self._return_to)
            self._return_to = 0

    # ------------------------------------------------------------ any thread
    def share(self, name: str, data: bytes, description: str, anchor=None, timeout: float = 15):
        """Open the share window offering one file. Returns once it is showing."""
        if not self.supported or not self.ready:
            raise CipherShareError('The share window is not available here; it needs Windows 10 or 11.')
        done = threading.Event()
        outcome = {}

        def task():
            try:
                self._show(name, data, description, anchor)
            except (OSError, CipherShareError) as ex:
                outcome['error'] = str(ex)
            except Exception as ex:              # never let a share failure stop the window loop
                outcome['error'] = f'Unexpected problem while opening the share window ({type(ex).__name__}).'
            finally:
                done.set()

        self._tasks.put(task)
        if not done.wait(timeout):
            raise CipherShareError('The share window did not respond.')
        if 'error' in outcome:
            raise CipherShareError(outcome['error'])
