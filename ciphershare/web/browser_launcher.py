"""Opens the interface in a window."""
import os
import subprocess
import sys
import webbrowser
from pathlib import Path


class BrowserLauncher:
    """Shows the page in its own window without address bar or tabs, using the
    app mode of Microsoft Edge or Google Chrome. Where neither is installed the
    page opens as an ordinary tab of the default browser."""

    WINDOW_SIZE = '1240,860'
    WINDOWS_BROWSERS = (
        ('ProgramFiles(x86)', r'Microsoft\Edge\Application\msedge.exe'),
        ('ProgramFiles', r'Microsoft\Edge\Application\msedge.exe'),
        ('ProgramFiles', r'Google\Chrome\Application\chrome.exe'),
        ('ProgramFiles(x86)', r'Google\Chrome\Application\chrome.exe'),
        ('LocalAppData', r'Google\Chrome\Application\chrome.exe'),
    )

    def app_browser(self):
        """Path of a browser that has an app mode, or None."""
        if sys.platform != 'win32':
            return None
        for variable, tail in self.WINDOWS_BROWSERS:
            base = os.environ.get(variable)
            if base and (Path(base) / tail).is_file():
                return Path(base) / tail
        return None

    def open(self, url: str) -> str:
        """Open the page; returns a few words on how it was opened."""
        browser = self.app_browser()
        if browser is not None:
            try:
                subprocess.Popen([str(browser), f'--app={url}', f'--window-size={self.WINDOW_SIZE}'],
                                 stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL, close_fds=True)
                return f'its own {browser.stem} window'
            except OSError:
                pass
        if webbrowser.open(url):
            return 'your default browser'
        return ''
