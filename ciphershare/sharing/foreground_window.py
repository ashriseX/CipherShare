"""Which window the user is working in, and bringing one of ours there."""
import ctypes
from ctypes import wintypes


class ForegroundWindow:
    """Windows opens the share window only for the window that is in front.

    CipherShare's interface lives in a browser window, so its helper window has
    to come to the front first. Windows refuses that to a program working in the
    background unless it briefly joins the input queue of the window in front.
    """

    _api = None

    @classmethod
    def _libraries(cls):
        if cls._api is None:
            user32 = ctypes.WinDLL('user32', use_last_error=True)
            kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
            user32.GetForegroundWindow.restype = wintypes.HWND
            user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.c_void_p]
            user32.GetWindowThreadProcessId.restype = wintypes.DWORD
            user32.AttachThreadInput.argtypes = [wintypes.DWORD, wintypes.DWORD, wintypes.BOOL]
            user32.BringWindowToTop.argtypes = [wintypes.HWND]
            user32.SetForegroundWindow.argtypes = [wintypes.HWND]
            kernel32.GetCurrentThreadId.restype = wintypes.DWORD
            cls._api = (user32, kernel32)
        return cls._api

    @classmethod
    def current(cls) -> int:
        """Handle of the window in front, or 0 when there is none."""
        user32, _ = cls._libraries()
        return user32.GetForegroundWindow() or 0

    @classmethod
    def bring_forward(cls, hwnd: int) -> bool:
        """Put window ``hwnd`` in front. True when it is in front afterwards."""
        user32, kernel32 = cls._libraries()
        front = user32.GetForegroundWindow() or 0
        if front == hwnd:
            return True
        this_thread = kernel32.GetCurrentThreadId()
        front_thread = user32.GetWindowThreadProcessId(front, None) if front else 0
        joined = bool(front_thread and front_thread != this_thread
                      and user32.AttachThreadInput(this_thread, front_thread, True))
        try:
            user32.BringWindowToTop(hwnd)
            user32.SetForegroundWindow(hwnd)
        finally:
            if joined:
                user32.AttachThreadInput(this_thread, front_thread, False)
        return (user32.GetForegroundWindow() or 0) == hwnd
