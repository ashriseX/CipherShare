"""The local server and its API, exercised over real HTTP on a free port."""
import base64
import http.client
import json
import shutil
import socket
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from ciphershare import Algorithm, CipherShareError
from ciphershare.ciphers import VigenereCipher
from ciphershare.inspection import AntivirusResult
from ciphershare.keys import KeyPair, KeyStore, PostQuantumSupport, PrivateKeyFile, PublicKeyFile
from ciphershare.limits import Limits
from ciphershare.packages import Package
from ciphershare.web import Api, LocalServer, Presence, Services, StaticFiles
from ciphershare.web.inputs import Inputs
from ciphershare.web.job_runner import JobRunner

from .samples import Samples
from .support import ENGLISH, PASSPHRASE, flip


class FakeShareHost:
    """Stands in for the share window, which needs a desktop."""
    supported = ready = True

    def __init__(self):
        self.shared = []

    def share(self, name, data, description, anchor=None, timeout=15):
        self.shared.append((name, data, description, anchor))


class FakeAntivirus:
    """Stands in for Microsoft Defender, so the tests do not depend on it."""
    ENGINE = 'Test Antivirus'
    available = True

    def __init__(self):
        self.scanned = []

    def scan(self, name, data):
        self.scanned.append((name, data))
        if b'KNOWN-BAD' in data:
            return AntivirusResult(AntivirusResult.THREAT, self.ENGINE, ['Test:Threat/Example'], 0.01)
        return AntivirusResult(AntivirusResult.CLEAN, self.ENGINE, [], 0.01)


class ServerTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._scrypt = PrivateKeyFile.SCRYPT_N
        PrivateKeyFile.SCRYPT_N = 2 ** 15
        cls.folder = Path(tempfile.mkdtemp(prefix='ciphershare-web-test-'))
        static = cls.folder / 'static'
        (static / 'css').mkdir(parents=True)
        (static / 'index.html').write_text('<meta name="ciphershare-token" content="{{token}}">', 'utf-8')
        (static / 'css' / 'app.css').write_text('body{}', 'utf-8')
        (static / 'notes.txt').write_text('not served', 'utf-8')
        (cls.folder / 'secret.css').write_text('outside the interface folder', 'utf-8')
        cls.share_host = FakeShareHost()
        cls.antivirus = FakeAntivirus()
        cls.services = Services(key_store=KeyStore(cls.folder / 'data'), share_host=cls.share_host,
                                antivirus=cls.antivirus)
        cls.emptied = []
        cls.presence = Presence(on_empty=lambda: cls.emptied.append(time.monotonic()))
        cls.presence.GRACE_SECONDS = 0.3
        cls.server = LocalServer(Api(cls.services), cls.presence, StaticFiles(static))
        cls.server.start()
        cls.host = f'127.0.0.1:{cls.server.port}'

    @classmethod
    def tearDownClass(cls):
        cls.server.stop()
        PrivateKeyFile.SCRYPT_N = cls._scrypt
        shutil.rmtree(cls.folder, ignore_errors=True)

    def request(self, method, path, body=None, headers=None, token=True, raw=False):
        connection = http.client.HTTPConnection('127.0.0.1', self.server.port, timeout=30)
        try:
            send = {}
            if method == 'POST':
                send['Content-Type'] = 'application/json'
                if token:
                    send['X-CipherShare-Token'] = self.server.token
            send.update(headers or {})
            data = body if isinstance(body, (bytes, type(None))) else json.dumps(body).encode('utf-8')
            connection.request(method, path, body=data, headers=send)
            response = connection.getresponse()
            content = response.read()
            if raw:
                return response, content
            return response.status, (json.loads(content) if content else None)
        finally:
            connection.close()

    def call(self, route, /, **payload):
        status, result = self.request('POST', '/api/' + route, payload)
        if status != 200:
            raise CipherShareError(f'{status}: {result["error"]}')
        return result

    def refused(self, route, pattern, /, **payload):
        status, result = self.request('POST', '/api/' + route, payload)
        self.assertEqual(status, 400, result)
        self.assertRegex(result['error'], pattern)


class RequestGuardTests(ServerTestCase):
    def test_page_carries_the_token_and_security_headers(self):
        response, content = self.request('GET', '/', raw=True)
        self.assertEqual(response.status, 200)
        self.assertIn(self.server.token.encode(), content)
        self.assertNotIn(b'{{token}}', content)
        policy = response.getheader('Content-Security-Policy')
        self.assertIn("default-src 'none'", policy)
        self.assertIn("script-src 'self'", policy)
        self.assertIn("frame-ancestors 'none'", policy)
        self.assertNotIn('unsafe', policy)
        self.assertEqual(response.getheader('X-Content-Type-Options'), 'nosniff')
        self.assertEqual(response.getheader('Cache-Control'), 'no-store')
        self.assertEqual(response.getheader('Cross-Origin-Resource-Policy'), 'same-origin')
        self.assertIsNone(response.getheader('Access-Control-Allow-Origin'))
        self.assertNotIn('Python', response.getheader('Server'))

    def test_only_interface_files_are_served(self):
        response, content = self.request('GET', '/css/app.css', raw=True)
        self.assertEqual((response.status, content), (200, b'body{}'))
        self.assertEqual(response.getheader('Content-Type'), 'text/css; charset=utf-8')
        for path in ('/notes.txt', '/index.html', '/css/', '/css/../../secret.css', '/../secret.css',
                     '/css/..%2f..%2fsecret.css', '/%2e%2e/secret.css', '/css\\..\\..\\secret.css',
                     '//secret.css', '/C:/Windows/win.ini', '/api/state', '/nothing'):
            with self.subTest(path=path):
                self.assertEqual(self.request('GET', path)[0], 404)

    def test_a_new_token_every_run(self):
        other = LocalServer(Api(self.services))
        try:
            self.assertNotEqual(other.token, self.server.token)
            self.assertGreaterEqual(len(other.token), 40)
            self.assertNotEqual(other.port, self.server.port)
        finally:
            other.stop()

    def test_api_needs_the_token(self):
        self.assertEqual(self.request('POST', '/api/state', {})[0], 200)
        self.assertEqual(self.request('POST', '/api/state', {}, token=False)[0], 403)
        for wrong in ('', 'x', self.server.token[:-1], self.server.token + 'x', 'é'):
            status, result = self.request('POST', '/api/state', {}, {'X-CipherShare-Token': wrong.encode('utf-8').decode('latin-1')})
            self.assertEqual(status, 403)
            self.assertNotIn(self.server.token, json.dumps(result))
        # the token is not accepted anywhere but the header
        self.assertEqual(self.request('POST', '/api/state?token=' + self.server.token, {}, token=False)[0], 403)
        self.assertEqual(self.request('POST', '/api/state', {'token': self.server.token}, token=False)[0], 403)

    def test_other_hosts_and_sites_are_refused(self):
        for host in ('evil.example', f'evil.example:{self.server.port}', '127.0.0.1', '127.0.0.1:1',
                     f'127.0.0.1.evil.example:{self.server.port}', ''):
            with self.subTest(host=host):
                self.assertEqual(self.request('GET', '/', headers={'Host': host})[0], 403)
                self.assertEqual(self.request('POST', '/api/state', {}, {'Host': host})[0], 403)
        self.assertEqual(self.request('GET', '/', headers={'Host': f'localhost:{self.server.port}'}, raw=True)[0].status, 200)
        for origin in ('https://evil.example', 'null', f'http://127.0.0.1:{self.server.port + 1}',
                       f'https://127.0.0.1:{self.server.port}'):
            with self.subTest(origin=origin):
                self.assertEqual(self.request('POST', '/api/state', {}, {'Origin': origin})[0], 403)
        self.assertEqual(self.request('POST', '/api/state', {}, {'Origin': f'http://{self.host}'})[0], 200)
        for site in ('cross-site', 'same-site'):
            self.assertEqual(self.request('POST', '/api/state', {}, {'Sec-Fetch-Site': site})[0], 403)
            self.assertEqual(self.request('GET', '/', headers={'Sec-Fetch-Site': site})[0], 403)

    def test_malformed_requests(self):
        self.assertEqual(self.request('POST', '/api/state', b'{}', {'Content-Type': 'text/plain'})[0], 415)
        self.assertEqual(self.request('POST', '/api/state', b'{}', {'Content-Type': 'application/x-www-form-urlencoded'})[0], 415)
        self.assertEqual(self.request('POST', '/api/nothing', {})[0], 404)
        self.assertEqual(self.request('POST', '/elsewhere', {})[0], 404)
        self.assertEqual(self.request('POST', '/api/state', b'{not json')[0], 400)
        self.assertEqual(self.request('POST', '/api/state', b'[1, 2]')[0], 400)
        self.assertEqual(self.request('POST', '/api/state', b'[' * 200000)[0], 400)
        for method in ('PUT', 'DELETE', 'PATCH', 'OPTIONS', 'HEAD'):
            self.assertEqual(self.request(method, '/api/state', raw=True)[0].status, 405)
        self.assertEqual(self.request('GET', '/api/state')[0], 404)      # the API never answers GET

    def test_oversized_request_is_refused_without_reading_it(self):
        with socket.create_connection(('127.0.0.1', self.server.port), timeout=10) as raw:
            raw.sendall((f'POST /api/state HTTP/1.1\r\nHost: {self.host}\r\n'
                         f'X-CipherShare-Token: {self.server.token}\r\nContent-Type: application/json\r\n'
                         f'Content-Length: {64 * 1024 * 1024}\r\n\r\n').encode())
            self.assertIn(b' 413 ', raw.recv(4096).split(b'\r\n')[0])

    def test_errors_do_not_leak_details(self):
        with mock.patch.object(self.server._httpd.api, 'call', side_effect=RuntimeError('secret detail')):
            with mock.patch('traceback.print_exception'):
                status, result = self.request('POST', '/api/state', {})
        self.assertEqual(status, 500)
        self.assertNotIn('secret detail', result['error'])

    def test_presence_reports_when_the_page_goes_away(self):
        self.emptied.clear()
        raw = socket.create_connection(('127.0.0.1', self.server.port), timeout=10)
        raw.sendall((f'POST /api/presence HTTP/1.1\r\nHost: {self.host}\r\n'
                     f'X-CipherShare-Token: {self.server.token}\r\nContent-Length: 0\r\n\r\n').encode())
        self.assertIn(b'200', raw.recv(4096))
        deadline = time.monotonic() + 3
        while self.presence.count == 0 and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertEqual(self.presence.count, 1)
        self.assertEqual(self.emptied, [])
        raw.close()
        deadline = time.monotonic() + 8
        while not self.emptied and time.monotonic() < deadline:
            time.sleep(0.1)
        self.assertEqual(self.presence.count, 0)
        self.assertEqual(len(self.emptied), 1)

    def test_presence_needs_the_token_too(self):
        self.assertEqual(self.request('POST', '/api/presence', b'', token=False)[0], 403)


class ApiFlowTests(ServerTestCase):
    def b64(self, data: bytes) -> str:
        return base64.b64encode(data).decode('ascii')

    def test_state(self):
        state = self.call('state')
        self.assertEqual([engine['algorithm'] for engine in state['engines']][0], Algorithm.PQ_X25519_MLKEM)
        self.assertEqual(len(state['engines']), 6)
        self.assertEqual(state['post_quantum']['available'], PostQuantumSupport.available)
        self.assertTrue(state['share_window'])
        self.assertEqual(state['limits']['file_bytes'], 8 * 1024 * 1024)
        self.assertEqual(state['limits']['scan_bytes'], 20 * 1024 * 1024)
        self.assertEqual(state['antivirus'], {'available': True, 'engine': 'Test Antivirus'})
        self.assertNotIn(self.server.token, json.dumps(state))

    def test_shared_key_round_trips(self):
        secrets_ = self.call('secrets/new')
        self.assertRegex(secrets_['hmac_key'], r'^[0-9a-f]{64}$')
        text = 'Meet at nine.\nBring the report — naïve café.\n'.encode('utf-8')
        for algorithm in (Algorithm.AES, Algorithm.HYBRID, Algorithm.CAESAR, Algorithm.VIGENERE):
            with self.subTest(algorithm=algorithm):
                made = self.call('encrypt', algorithm=algorithm, name='C:\\secret\\note.txt', data=self.b64(text),
                                 **secrets_)
                self.assertEqual(made['file_name'], 'note.txt.cshare.txt')
                self.assertEqual(made['summary']['original_bytes'], len(text))
                self.assertNotIn(secrets_['aes_key'], made['package'])
                self.assertNotIn(secrets_['hmac_key'], made['package'])
                seen = self.call('inspect', package=made['package'])
                self.assertEqual((seen['algorithm'], seen['original_name'], seen['needs_settings']),
                                 (algorithm, 'note.txt', False))
                self.assertIsNone(seen['recipient'])
                opened = self.call('decrypt', package=made['package'], hmac_key=secrets_['hmac_key'],
                                   aes_key=secrets_['aes_key'])
                self.assertEqual(base64.b64decode(opened['data']), text)
                self.assertEqual(opened['name'], 'note.txt')
                self.assertEqual(opened['preview'], text.decode('utf-8'))
                wrong = self.call('secrets/new')
                self.refused('decrypt', 'failed', package=made['package'], hmac_key=wrong['hmac_key'],
                             aes_key=wrong['aes_key'])

    def test_a_received_file_is_inspected(self):
        plain = self.call('scan/inspect', name='notes.txt', data=self.b64(b'just a few words\n'))['report']
        self.assertEqual((plain['kind']['key'], plain['verdict'], plain['findings']), ('text', 'clear', []))
        disguised = self.call('scan/inspect', name='Private Invoice.pdf.exe',
                              data=self.b64(Samples.program()))['report']
        self.assertEqual((disguised['kind']['key'], disguised['verdict']), ('pe', 'danger'))
        self.assertIn('The name is disguised to hide that the file runs',
                      [finding['title'] for finding in disguised['findings']])
        self.assertEqual(len(disguised['sha256']), 64)
        records = self.call('records')['records']
        self.assertEqual([(r['action'], r['algorithm'], r['outcome']) for r in records[-2:]],
                         [('scan', 'text file', 'no warning signs'), ('scan', 'Windows program', 'do not open')])
        self.assertNotIn('Private Invoice', json.dumps(records))

    def test_the_antivirus_is_asked_about_the_same_file(self):
        clean = self.call('scan/antivirus', name='notes.txt', data=self.b64(b'harmless'))['antivirus']
        self.assertEqual((clean['status'], clean['engine'], clean['threats']), ('clean', 'Test Antivirus', []))
        self.assertEqual(self.antivirus.scanned[-1], ('notes.txt', b'harmless'))
        found = self.call('scan/antivirus', name='x.bin', data=self.b64(b'..KNOWN-BAD..'))['antivirus']
        self.assertEqual((found['status'], found['threats']), ('threat', ['Test:Threat/Example']))
        outcomes = [(r['action'], r['outcome'], r['details']) for r in self.call('records')['records'][-2:]]
        self.assertEqual(outcomes, [('antivirus scan', 'no threats found', ''),
                                    ('antivirus scan', 'THREAT FOUND', 'Test:Threat/Example')])

    def test_scan_requests_are_checked(self):
        for route in ('scan/inspect', 'scan/antivirus'):
            with self.subTest(route=route):
                self.refused(route, 'Missing value: data', name='a.txt')
                self.refused(route, 'did not arrive intact', name='a.txt', data='***')
                self.refused(route, 'Value too long: name', name='n' * 500, data=self.b64(b'x'))
                self.refused(route, 'Invalid value: name', name=7, data=self.b64(b'x'))
                with mock.patch.object(Limits, 'MAX_SCAN_BYTES', 1024):
                    self.refused(route, 'exceeds the', data=self.b64(b'x' * 1027))
                    self.refused(route, 'Value too long: data', data=self.b64(b'x' * 4000))
        unnamed = self.call('scan/inspect', data=self.b64(b'%PDF-1.4\n%%EOF\n'))['report']
        self.assertEqual((unnamed['name'], unnamed['kind']['key']), ('file', 'pdf'))

    def test_decrypted_content_is_inspected_before_it_is_handed_over(self):
        key = self.call('secrets/new')['aes_key']
        cases = (('notes.txt', b'nothing special\n', 'text', 'clear'),
                 ('tidy.bat', Samples.quiet_batch().encode(), 'batch', 'caution'),
                 ('holiday.jpg.cmd', Samples.fetch_and_run().encode(), 'batch', 'danger'))
        for name, content, kind, verdict in cases:
            with self.subTest(name=name):
                made = self.call('encrypt', algorithm=Algorithm.AES, name=name, data=self.b64(content),
                                 aes_key=key)
                opened = self.call('decrypt', package=made['package'], aes_key=key)
                self.assertEqual(base64.b64decode(opened['data']), content)
                inspection = opened['inspection']
                self.assertEqual((inspection['name'], inspection['kind']['key'], inspection['verdict']),
                                 (name, kind, verdict))
        package_report = self.call('scan/inspect', name=made['file_name'],
                                   data=self.b64(made['package'].encode()))['report']
        self.assertEqual(package_report['kind']['key'], 'cshare')
        self.assertIn('The file inside has a disguised name',
                      [finding['title'] for finding in package_report['findings']])

    def test_request_values_are_checked(self):
        good = self.b64(b'hello')
        key = self.call('secrets/new')['aes_key']
        self.refused('encrypt', 'Missing value: algorithm', data=good)
        self.refused('encrypt', 'Unsupported', algorithm='ROT13', data=good)
        self.refused('encrypt', 'Invalid value: algorithm', algorithm=5, data=good)
        self.refused('encrypt', 'Missing value: data', algorithm=Algorithm.AES, aes_key=key)
        self.refused('encrypt', 'did not arrive intact', algorithm=Algorithm.AES, aes_key=key, data='***')
        self.refused('encrypt', 'base64-encoded 32-byte', algorithm=Algorithm.AES, aes_key='short', data=good)
        self.refused('encrypt', 'UTF-8', algorithm=Algorithm.AES, aes_key=key, data=self.b64(b'\xff\xfe'))
        self.refused('encrypt', 'Value too long', algorithm=Algorithm.AES, aes_key=key, data=good, name='n' * 500)
        self.refused('encrypt', 'Shift|shift', algorithm=Algorithm.CAESAR, data=good,
                     hmac_key='ab' * 32, settings={'shift': 99})
        self.refused('encrypt', 'Invalid request', algorithm=Algorithm.CAESAR, data=good,
                     hmac_key='ab' * 32, settings='x')
        self.refused('inspect', 'CipherShare package', package='{"magic": "nope", "header": {}}')
        self.refused('decrypt', 'Invalid, damaged', package='hello')
        self.refused('decrypt', 'Missing value: package')

    @unittest.skipUnless(PostQuantumSupport.available, 'the installed cryptography package has no ML-KEM')
    def test_post_quantum_flow_with_stored_keys(self):
        self.refused('keys/create', 'at least 8', owner='Alice', passphrase='short')
        self.refused('keys/create', 'name|owner|Name|Owner', owner='', passphrase=PASSPHRASE)
        created = self.call('keys/create', owner='Alice Example', passphrase=PASSPHRASE)
        mine = created['key']
        self.assertTrue(mine['own'] and mine['verified'])
        self.assertEqual(len(mine['fingerprint_text'].splitlines()), 2)
        payload = bytes(range(256)) * 20
        for algorithm in Algorithm.POST_QUANTUM:
            with self.subTest(algorithm=algorithm):
                made = self.call('encrypt', algorithm=algorithm, name='photo.png', data=self.b64(payload),
                                 recipient=mine['fingerprint'])
                self.assertEqual(made['summary']['recipient']['owner'], 'Alice Example')
                self.assertEqual(made['file_name'], 'photo.png.cshare.txt')
                seen = self.call('inspect', package=made['package'])
                self.assertTrue(seen['recipient']['own'])
                self.assertEqual(seen['key_kind'], 'key_pair')
                self.refused('decrypt', 'Wrong passphrase', package=made['package'], passphrase='not this one')
                self.refused('decrypt', 'Enter the passphrase', package=made['package'])
                opened = self.call('decrypt', package=made['package'], passphrase=PASSPHRASE)
                self.assertEqual(base64.b64decode(opened['data']), payload)
                self.assertIsNone(opened['preview'])
                for field in ('ciphertext', 'tag', 'header', 'kem'):
                    result = self.call('integrity', package=made['package'], field=field, passphrase=PASSPHRASE)
                    self.assertTrue(result['rejected'])
                    self.refused('decrypt', '.', package=result['tampered'], passphrase=PASSPHRASE)
        # a package for a key that is not here names the problem instead of asking for a passphrase
        stranger = KeyPair.generate('Stranger')
        self.call('keys/import', text=PublicKeyFile.to_bytes(stranger.public).decode())
        made = self.call('encrypt', algorithm=Algorithm.PQ_MLKEM, name='a.bin', data=self.b64(b'x'),
                         recipient=stranger.fingerprint)
        self.assertFalse(self.call('inspect', package=made['package'])['recipient']['own'])
        self.refused('decrypt', 'not on this computer', package=made['package'], passphrase=PASSPHRASE)
        self.refused('encrypt', 'no longer on this computer', algorithm=Algorithm.PQ_MLKEM, name='a.bin',
                     data=self.b64(b'x'), recipient='ab' * 32)
        self.refused('encrypt', 'Invalid key fingerprint', algorithm=Algorithm.PQ_MLKEM, name='a.bin',
                     data=self.b64(b'x'), recipient='../../etc')

    @unittest.skipUnless(PostQuantumSupport.available, 'the installed cryptography package has no ML-KEM')
    def test_key_management(self):
        bob = KeyPair.generate('Bob')
        added = self.call('keys/import', text=PublicKeyFile.to_bytes(bob.public).decode())
        self.assertEqual(added['kind'], 'contact')
        self.assertFalse(added['key']['verified'])
        listed = self.call('keys/verify', fingerprint=bob.fingerprint, verified=True)
        self.assertTrue(next(k for k in listed['contacts'] if k['fingerprint'] == bob.fingerprint)['verified'])
        exported = self.call('keys/export', fingerprint=bob.fingerprint)
        self.assertEqual(PublicKeyFile.parse(exported['text']), bob.public)
        self.assertTrue(exported['name'].endswith('.cspub'))
        self.refused('keys/export', 'No private key', fingerprint=bob.fingerprint, part='private')
        self.refused('keys/remove', 'No private key', fingerprint=bob.fingerprint, kind='key_pair',
                     confirm_owner='Bob')
        listed = self.call('keys/remove', fingerprint=bob.fingerprint, kind='contact')
        self.assertNotIn(bob.fingerprint, [k['fingerprint'] for k in listed['contacts']])
        # a private key file is added only once its passphrase has opened it
        carol = KeyPair.generate('Carol')
        sealed = PrivateKeyFile.to_bytes(carol, PASSPHRASE).decode()
        asked = self.call('keys/import', text=sealed)
        self.assertEqual(asked, {'needs_passphrase': True, 'owner': 'Carol',
                                 'short': carol.fingerprint[:16].upper()})
        self.refused('keys/import', 'Wrong passphrase', text=sealed, passphrase='not this one')
        added = self.call('keys/import', text=sealed, passphrase=PASSPHRASE)
        self.assertEqual((added['kind'], added['key']['own']), ('key_pair', True))
        backup = self.call('keys/export', fingerprint=carol.fingerprint, part='private')
        self.assertEqual(backup['text'], sealed)                      # still sealed, never the raw key
        self.assertNotIn(carol.mlkem_seed.hex(), json.dumps(backup))
        self.refused('keys/import', 'already', text=PublicKeyFile.to_bytes(carol.public).decode())
        self.refused('keys/remove', 'exactly', fingerprint=carol.fingerprint, kind='key_pair',
                     confirm_owner='carol')
        listed = self.call('keys/remove', fingerprint=carol.fingerprint, kind='key_pair', confirm_owner='Carol')
        self.assertNotIn(carol.fingerprint, [k['fingerprint'] for k in listed['own']])
        self.refused('keys/import', 'Unsupported key file version', text='{"magic": "CIPHERSHARE-PUBLIC-KEY"}')
        self.refused('keys/import', 'not a CipherShare|Invalid|invalid', text='just some text')
        self.refused('keys/import', 'Value too long', text='x' * 20000)

    def test_a_contact_whose_key_pair_is_added_later_is_listed_once(self):
        frank = KeyPair.generate('Frank')
        self.call('keys/import', text=PublicKeyFile.to_bytes(frank.public).decode())
        listed = self.call('keys/import', text=PrivateKeyFile.to_bytes(frank, PASSPHRASE).decode(),
                           passphrase=PASSPHRASE)
        self.assertIn(frank.fingerprint, [k['fingerprint'] for k in listed['own']])
        self.assertNotIn(frank.fingerprint, [k['fingerprint'] for k in listed['contacts']])
        listed = self.call('keys/remove', fingerprint=frank.fingerprint, kind='key_pair', confirm_owner='Frank')
        self.assertIn(frank.fingerprint, [k['fingerprint'] for k in listed['contacts']])   # a contact again
        self.call('keys/remove', fingerprint=frank.fingerprint, kind='contact')

    def test_only_packages_and_public_keys_can_be_shared(self):
        self.share_host.shared.clear()
        key = self.call('secrets/new')['aes_key']
        made = self.call('encrypt', algorithm=Algorithm.AES, name='note.txt', data=self.b64(b'hi'), aes_key=key)
        self.call('share', kind='package', package=made['package'], name=made['file_name'],
                  anchor={'x': 640, 'y': 360})
        name, data, description, anchor = self.share_host.shared[-1]
        self.assertEqual((name, anchor), ('note.txt.cshare.txt', {'x': 640, 'y': 360}))
        self.assertEqual(Package.parse(data).original_name, 'note.txt')
        self.call('share', kind='package', package=made['package'], name='..\\..\\evil.exe')
        self.assertEqual(self.share_host.shared[-1][0], 'evil.exe.cshare.txt')
        self.refused('share', 'Invalid, damaged', kind='package', package='my private notes')
        self.refused('share', 'Invalid choice', kind='file', package=made['package'])
        self.refused('share', 'Unknown key', kind='public_key', fingerprint='ab' * 32)
        if PostQuantumSupport.available:
            sealed = PrivateKeyFile.to_bytes(KeyPair.generate('Dave'), PASSPHRASE).decode()
            self.refused('share', 'CipherShare package|Invalid', kind='package', package=sealed)
            mine = self.call('keys/create', owner='Erin', passphrase=PASSPHRASE)['key']
            self.call('share', kind='public_key', fingerprint=mine['fingerprint'])
            name, data, _, _ = self.share_host.shared[-1]
            self.assertTrue(name.startswith('Erin') and name.endswith('.cspub.txt'))
            self.assertEqual(PublicKeyFile.parse(data).fingerprint, mine['fingerprint'])
            self.assertNotIn(b'PRIVATE', data)

    def test_open_chat_checks_the_number(self):
        with mock.patch('webbrowser.open', return_value=True) as opened:
            self.assertEqual(self.call('open-chat', number='+92 300 1234567')['opened'],
                             'https://wa.me/923001234567')
            opened.assert_called_once_with('https://wa.me/923001234567')
            self.refused('open-chat', 'country code', number='0300 1234567')
            self.refused('open-chat', 'country code', number='923001234567&text=hello')
            self.assertEqual(opened.call_count, 1)

    def wait_for(self, job, seconds=60):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            status = self.call('jobs/status', job=job)
            if status['state'] != 'running':
                return status
            time.sleep(0.1)
        self.fail('job did not finish')

    def test_attack_job(self):
        cipher = VigenereCipher('LEMON').encrypt(ENGLISH)
        seen = self.call('analysis/describe', source=cipher)
        self.assertEqual((seen['is_package'], len(seen['frequencies']), len(seen['english'])), (False, 26, 26))
        started = self.call('attack/start', source=cipher, method=Algorithm.VIGENERE, baseline=ENGLISH, budget=20)
        self.assertEqual(started['state'], 'running')
        result = self.wait_for(started['job'])['result']
        self.assertEqual(result['status'], 'exact plaintext recovered')
        self.assertEqual(result['candidates'][0]['key'], 'LEMON')
        self.assertTrue(result['candidates'][0]['exact'])
        self.assertLessEqual(len(result['candidates'][0]['preview']), 400)
        self.assertEqual(len(result['frequencies']['baseline']), 26)
        # a classical package can be attacked directly; a modern one cannot
        hmac_key = self.call('secrets/new')['hmac_key']
        package = self.call('encrypt', algorithm=Algorithm.CAESAR, name='n.txt', data=self.b64(ENGLISH.encode()),
                            hmac_key=hmac_key, settings={'shift': 11})['package']
        self.assertEqual(self.call('analysis/describe', source=package)['algorithm'], Algorithm.CAESAR)
        self.refused('attack/start', 'Choose that cipher', source=package, method=Algorithm.VIGENERE)
        result = self.wait_for(self.call('attack/start', source=package, method=Algorithm.CAESAR)['job'])['result']
        self.assertEqual((result['candidates'][0]['key'], result['status']), ('11', 'unverified candidate'))
        self.assertIsNone(result['candidates'][0]['exact'])
        aes = self.call('encrypt', algorithm=Algorithm.AES, name='n.txt', data=self.b64(b'hello'),
                        aes_key=self.call('secrets/new')['aes_key'])['package']
        self.refused('analysis/describe', 'not applicable', source=aes)
        self.refused('attack/start', 'Invalid choice', source=cipher, method=Algorithm.AES)
        self.refused('jobs/status', 'no longer available', job='nothing')
        failed = self.wait_for(self.call('attack/start', source='too short', method=Algorithm.VIGENERE)['job'])
        self.assertEqual(failed['state'], 'error')
        self.assertIn('15 English letters', failed['error'])

    def test_benchmark_job_and_records(self):
        started = self.call('benchmark/start', data=self.b64(ENGLISH.encode()), repeat=2)
        result = self.wait_for(started['job'])['result']
        expected = 4 if PostQuantumSupport.available else 2
        self.assertEqual(len(result['engines']), expected)
        hybrid = next(e for e in result['engines'] if e['algorithm'] == Algorithm.HYBRID)
        self.assertEqual(len(hybrid['frequencies']), 26)
        self.assertEqual(set(hybrid['stages']), {'caesar_ms', 'vigenere_ms', 'transposition_ms'})
        self.assertEqual(len(result['input_frequencies']), 26)
        self.refused('benchmark/start', 'out of range', data=self.b64(b'x'), repeat=500)
        records = self.call('records')
        self.assertEqual(records['fields'][0], 'timestamp_utc')
        self.assertEqual(sum(r['action'] == 'benchmark' for r in records['records'][-expected:]), expected)
        csv = self.call('records/csv')
        self.assertTrue(csv['name'].endswith('.csv'))
        self.assertIn('benchmark', csv['text'])

    def test_jobs_can_be_cancelled_and_are_limited(self):
        runner = JobRunner()
        import threading
        release = threading.Event()
        first = runner.start('test', lambda job: release.wait(10))
        second = runner.start('test', lambda job: release.wait(10))
        with self.assertRaisesRegex(CipherShareError, 'still running'):
            runner.start('test', lambda job: None)
        self.assertTrue(runner.cancel(first.id).cancel_event.is_set())
        release.set()
        deadline = time.monotonic() + 5
        while (first.state == 'running' or second.state == 'running') and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertEqual(second.state, 'done')
        self.assertEqual(runner.start('test', lambda job: 7).kind, 'test')

    def test_integrity_and_records_for_shared_keys(self):
        key = self.call('secrets/new')['aes_key']
        made = self.call('encrypt', algorithm=Algorithm.AES, name='n.txt', data=self.b64(b'hello'), aes_key=key)
        result = self.call('integrity', package=made['package'], field='tag', aes_key=key)
        self.assertTrue(result['rejected'])
        self.assertEqual(result['tampered_name'], 'tampered_n.txt.cshare.txt')
        self.assertNotEqual(result['tampered'], made['package'])
        self.refused('integrity', 'Only post-quantum', package=made['package'], field='kem', aes_key=key)
        self.refused('integrity', 'authentication failed', package=made['package'], field='tag',
                     aes_key=self.call('secrets/new')['aes_key'])
        self.refused('decrypt', 'authentication failed', package=made['package'].replace(
            json.loads(made['package'])['tag'], flip(json.loads(made['package'])['tag'])), aes_key=key)
        actions = [(r['action'], r['outcome']) for r in self.call('records')['records']]
        self.assertIn(('integrity test', 'tampering detected'), actions)
        self.assertIn(('decrypt', 'rejected'), actions)
        self.assertNotIn(key, json.dumps(self.call('records')))


class InputsTests(unittest.TestCase):
    def test_types_are_enforced(self):
        with self.assertRaises(CipherShareError):
            Inputs([])
        inputs = Inputs({'n': 5, 'flag': True, 'text': 'x', 'list': ['a', 2], 'big': 'x' * 10, 'f': 1.5})
        self.assertEqual(inputs.integer('n', low=1, high=9), 5)
        for call in (lambda: inputs.integer('flag'), lambda: inputs.integer('f'), lambda: inputs.integer('text'),
                     lambda: inputs.integer('n', low=6), lambda: inputs.boolean('n'), lambda: inputs.text('n'),
                     lambda: inputs.text('big', limit=5), lambda: inputs.text_list('list'),
                     lambda: inputs.choice('text', ('a', 'b')), lambda: inputs.fingerprint('text'),
                     lambda: inputs.raw('list'), lambda: inputs.raw('f'), lambda: inputs.text('absent'),
                     lambda: inputs.mapping('text')):
            with self.assertRaises(CipherShareError):
                call()
        self.assertEqual(inputs.text('absent', 'fallback'), 'fallback')
        self.assertIsNone(inputs.mapping('absent'))
        self.assertTrue(inputs.boolean('flag'))


if __name__ == '__main__':
    unittest.main()
