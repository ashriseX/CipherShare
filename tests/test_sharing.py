"""WhatsApp link, share folders and safe file names (the share window itself needs a desktop)."""
import os
import sys
import time
import unittest
from pathlib import Path
from unittest import mock

from ciphershare import CipherShareError
from ciphershare.filename import FileName
from ciphershare.sharing import ShareFolder, ShareHost, WhatsAppLink
from ciphershare.sharing.foreground_window import ForegroundWindow


class WhatsAppLinkTests(unittest.TestCase):
    def test_numbers(self):
        self.assertEqual(WhatsAppLink.url('+92 300 1234567'), 'https://wa.me/923001234567')
        self.assertEqual(WhatsAppLink.normalize('(1) 415-555-2671'), '14155552671')
        for bad in ('', '03001234567', '12345', '+92 300 12345678901234', 'abc', '+92300123456x',
                    '923001234567?text=hi', '92300/../1234567', None):
            with self.assertRaisesRegex(CipherShareError, 'country code'):
                WhatsAppLink.url(bad)


class FileNameTests(unittest.TestCase):
    def test_safe(self):
        self.assertEqual(FileName.safe('report.txt'), 'report.txt')
        self.assertEqual(FileName.safe('..\\..\\Windows\\win.ini'), 'win.ini')
        self.assertEqual(FileName.safe('../../etc/passwd'), 'passwd')
        self.assertEqual(FileName.safe('C:\\Users\\x\\a.txt'), 'a.txt')
        self.assertEqual(FileName.safe('a<b>c:d"e|f?g*.txt'), 'a_b_c_d_e_f_g_.txt')
        self.assertEqual(FileName.safe(''), 'recovered.txt')
        self.assertEqual(FileName.safe('..'), 'recovered.txt')
        self.assertEqual(FileName.safe('.', 'x.bin'), 'x.bin')
        self.assertNotIn('\n', FileName.safe('a\nb.txt'))


class ShareFolderTests(unittest.TestCase):
    def test_place_and_cleanup(self):
        folder = ShareFolder.place('..\\evil\\photo.cshare.txt', b'package bytes')
        try:
            self.assertTrue(folder.name.startswith(ShareFolder.PREFIX))
            self.assertEqual([p.name for p in folder.iterdir()], ['photo.cshare.txt'])
            self.assertEqual((folder / 'photo.cshare.txt').read_bytes(), b'package bytes')
            ShareFolder.remove_old()                       # a fresh copy is kept for WhatsApp to read
            self.assertTrue(folder.exists())
            old = time.time() - ShareFolder.KEEP_SECONDS - 60
            os.utime(folder, (old, old))
            ShareFolder.remove_old()
            self.assertFalse(folder.exists())
        finally:
            ShareFolder.remove_old(keep_seconds=-1) if folder.exists() else None

    def test_share_host_refuses_until_its_window_runs(self):
        host = ShareHost()
        self.assertFalse(host.ready)
        with self.assertRaisesRegex(CipherShareError, 'not available'):
            host.share('a.cshare.txt', b'x', 'test')


class FakeHelperWindow:
    """Stands in for the invisible Tk window the share window is anchored to."""
    HANDLE = 0x5150

    def __init__(self):
        self.places = []

    def winfo_screenwidth(self):
        return 1280

    def winfo_screenheight(self):
        return 720

    def geometry(self, place):
        self.places.append(place)

    def update(self):
        pass

    def wm_frame(self):
        return hex(self.HANDLE)


class ShareHostFrontTests(unittest.TestCase):
    """Windows shows the share window only for the window in front, and the
    interface lives in a browser window. So the helper window has to come
    forward first and give the front back afterwards."""
    BROWSER, SHARE_WINDOW = 0xB10, 0x5A4E

    def setUp(self):
        self.host = ShareHost()
        self.host._root = FakeHelperWindow()
        self.front = self.BROWSER
        self.brought = []
        self.shown = []

        def bring_forward(handle):
            self.brought.append(handle)
            if self.allowed:
                self.front = handle
            return self.allowed

        test = self

        class FakeShareWindow:
            def __init__(self, handle):
                test.anchor = handle

            def show(self, folder, title, description):
                if test.share_fails:
                    raise OSError('The share window could not be opened.')
                test.shown.append((folder, title, description))

        self.allowed, self.share_fails = True, False
        patches = [mock.patch.object(ForegroundWindow, 'current', side_effect=lambda: self.front),
                   mock.patch.object(ForegroundWindow, 'bring_forward', side_effect=bring_forward),
                   mock.patch('ciphershare.sharing.windows_share_window.WindowsShareWindow', FakeShareWindow),
                   mock.patch.object(ShareFolder, 'place', return_value=Path('share-folder'))]
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)

    def show(self):
        self.host._show('note.cshare.txt', b'package', 'A package', {'x': 5000, 'y': -3})

    def test_helper_window_comes_forward_before_the_share_window_opens(self):
        self.show()
        self.assertEqual(self.brought, [FakeHelperWindow.HANDLE])
        self.assertEqual(self.anchor, FakeHelperWindow.HANDLE)
        self.assertEqual(self.shown, [('share-folder', 'note.cshare.txt', 'A package')])
        self.assertEqual(self.host._root.places, ['1x1+1279+0'])          # kept on the screen

    def test_refused_when_windows_keeps_the_helper_window_behind(self):
        self.allowed = False
        with self.assertRaisesRegex(CipherShareError, 'did not let CipherShare open the share window'):
            self.show()
        self.assertEqual(self.shown, [])
        self.host._hand_front_back()
        self.assertEqual(self.brought, [FakeHelperWindow.HANDLE])          # nothing to give back

    def test_front_goes_back_to_the_browser_when_the_share_window_closes(self):
        self.show()
        self.front = self.SHARE_WINDOW
        for _ in range(3):
            self.host._hand_front_back()
        self.assertEqual(self.brought, [FakeHelperWindow.HANDLE])          # left alone while it is open
        self.front = FakeHelperWindow.HANDLE                               # closed: Windows fell back to the helper
        self.host._hand_front_back()
        self.assertEqual(self.brought, [FakeHelperWindow.HANDLE, self.BROWSER])
        self.host._hand_front_back()
        self.assertEqual(len(self.brought), 2)                             # once only

    def test_helper_window_is_not_left_in_front_while_the_share_window_is_still_coming(self):
        self.show()
        self.host._hand_front_back()                                       # share window not up yet
        self.assertEqual(self.brought, [FakeHelperWindow.HANDLE])
        self.host._shown_at -= ShareHost.SETTLE_SECONDS + 1                # it never came
        self.host._hand_front_back()
        self.assertEqual(self.brought, [FakeHelperWindow.HANDLE, self.BROWSER])

    def test_front_goes_back_at_once_when_the_share_window_fails(self):
        self.share_fails = True
        with self.assertRaises(OSError):
            self.show()
        self.assertEqual(self.brought, [FakeHelperWindow.HANDLE, self.BROWSER])

    def test_stops_watching_when_another_program_stays_in_front(self):
        self.show()
        self.front = 0xABC                                                 # WhatsApp took over
        self.host._shown_at -= ShareHost.FOLLOW_SECONDS + 1
        self.host._hand_front_back()
        self.front = FakeHelperWindow.HANDLE
        self.host._hand_front_back()
        self.assertEqual(self.brought, [FakeHelperWindow.HANDLE])


@unittest.skipUnless(sys.platform == 'win32', 'needs Windows')
class ForegroundWindowTests(unittest.TestCase):
    def test_reports_a_window_handle(self):
        self.assertIsInstance(ForegroundWindow.current(), int)

    def test_a_window_already_in_front_needs_nothing(self):
        front = ForegroundWindow.current()
        if front:
            self.assertTrue(ForegroundWindow.bring_forward(front))


if __name__ == '__main__':
    unittest.main()
