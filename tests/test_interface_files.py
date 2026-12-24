"""The browser interface as it ships: every file it refers to must exist and be
served, and nothing in it may need a looser content security policy."""
import posixpath
import re
import unittest

from ciphershare.web import StaticFiles


class InterfaceFilesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.static = StaticFiles()
        cls.index = (cls.static.folder / StaticFiles.INDEX).read_text(encoding='utf-8')
        cls.scripts = {path: cls.static.get(path)[1].decode('utf-8')
                       for path in cls.static.paths() if path.endswith('.js')}

    def test_page_takes_the_token_and_links_only_served_files(self):
        self.assertEqual(self.index.count(StaticFiles.TOKEN_PLACEHOLDER), 1)
        self.assertIn(b'content="abc123"', self.static.index('abc123'))
        linked = re.findall(r'(?:src|href)="([^"]+)"', self.index)
        self.assertIn('/js/main.js', linked)
        for path in linked:
            self.assertIsNotNone(self.static.get(path), f'{path} is linked by the page but not served')

    def test_every_import_is_served(self):
        self.assertGreater(len(self.scripts), 20)
        for path, source in self.scripts.items():
            imports = re.findall(r"^import\b[^;]*?\bfrom\s+'([^']+)';", source, re.MULTILINE | re.DOTALL)
            self.assertEqual(len(imports), len(re.findall(r'^import\b', source, re.MULTILINE)), path)
            for target in imports:
                resolved = posixpath.normpath(posixpath.join(posixpath.dirname(path), target))
                self.assertTrue(resolved in self.scripts, f'{path} imports {target}, which is not served')

    def test_nothing_needs_a_looser_security_policy(self):
        # the policy allows scripts and styles from the program's own files only
        self.assertIsNone(re.search(r'<script(?![^>]*\bsrc=)', self.index), 'inline script in the page')
        self.assertNotRegex(self.index, r'<style|\sstyle=|\son\w+=|https?://')
        for path, source in self.scripts.items():
            self.assertNotRegex(source, r'\binnerHTML\b|\bouterHTML\b|insertAdjacentHTML|document\.write|\beval\(|new Function',
                                f'{path} builds markup from text')
            self.assertNotRegex(source, r'https?://(?!www\.w3\.org/)', f'{path} refers to another site')

    def test_only_interface_file_types_are_served(self):
        for path in self.static.paths():
            self.assertRegex(path, r'^/(css|js|img)/[\w./-]+\.(css|js|svg|png|ico)$')
        self.assertIsNone(self.static.get('/index.html'))
        self.assertIsNone(self.static.get('/js/../../local_server.py'))


if __name__ == '__main__':
    unittest.main()
