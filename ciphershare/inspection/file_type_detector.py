"""Working out what a file really is from its content."""
import struct

from .file_kind import FileKind
from .file_kinds import FileKinds
from .text_sample import TextSample
from .zip_directory import ZipDirectory


class FileTypeDetector:
    """Recognises a file by its first bytes (its "magic number") instead of
    trusting its name."""

    # (signature, offset, kind key), checked in order
    SIGNATURES = (
        (b'\x7fELF', 0, 'elf'),
        (b'\xfe\xed\xfa\xce', 0, 'macho'), (b'\xfe\xed\xfa\xcf', 0, 'macho'),
        (b'\xce\xfa\xed\xfe', 0, 'macho'), (b'\xcf\xfa\xed\xfe', 0, 'macho'),
        (b'\x89PNG\r\n\x1a\n', 0, 'png'), (b'\xff\xd8\xff', 0, 'jpeg'),
        (b'GIF87a', 0, 'gif'), (b'GIF89a', 0, 'gif'),
        (b'II*\x00', 0, 'tiff'), (b'MM\x00*', 0, 'tiff'),
        (b'Rar!\x1a\x07', 0, 'rar'), (b"7z\xbc\xaf'\x1c", 0, '7z'), (b'\x1f\x8b', 0, 'gzip'),
        (b'BZh', 0, 'bzip2'), (b'\xfd7zXZ\x00', 0, 'xz'), (b'MSCF', 0, 'cab'),
        (b'ustar', 257, 'tar'), (b'CD001', 0x8001, 'iso'),
        (b'L\x00\x00\x00\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00F', 0, 'lnk'),
        (b'{\\rtf', 0, 'rtf'), (b'ID3', 0, 'mp3'), (b'OggS', 0, 'ogg'), (b'fLaC', 0, 'flac'),
        (b'\x1aE\xdf\xa3', 0, 'matroska'), (b'SQLite format 3\x00', 0, 'sqlite'), (b'dex\n', 0, 'dex'),
        (b'\x00\x01\x00\x00\x00', 0, 'font'), (b'OTTO', 0, 'font'), (b'ttcf', 0, 'font'),
        (b'wOFF', 0, 'font'), (b'wOF2', 0, 'font'),
    )
    OLE = b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1'
    INSTALLER_CLASS = b'\x84\x10\x0c\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00F'
    PICTURE_BRANDS = (b'heic', b'heix', b'hevc', b'mif1', b'msf1', b'avif')

    def detect(self, data: bytes, name: str = '') -> FileKind:
        return FileKinds.get(self._key(data, self.extension(name)))

    @staticmethod
    def extension(name: str) -> str:
        """The part of the name Windows uses to decide how to open the file."""
        name = str(name).replace('\\', '/').rsplit('/', 1)[-1].rstrip(' .')
        dot = name.rfind('.')
        return name[dot:].lower() if dot > 0 else ''

    @classmethod
    def is_windows_program(cls, data: bytes, offset: int = 0) -> bool:
        """Whether a Windows program (PE file) starts at ``offset``."""
        if data[offset:offset + 2] != b'MZ' or offset + 64 > len(data):
            return False
        header, = struct.unpack_from('<I', data, offset + 60)
        return 64 <= header <= 4096 and data[offset + header:offset + header + 4] == b'PE\x00\x00'

    def _key(self, data: bytes, extension: str) -> str:
        if not data:
            return 'empty'
        if data[:2] == b'MZ':
            # Old DOS programs have no PE header; Windows still treats them as programs.
            return 'pe'
        for signature, offset, key in self.SIGNATURES:
            if data[offset:offset + len(signature)] == signature:
                return key
        if data[:4] == b'\xca\xfe\xba\xbe' and len(data) >= 8:
            # Shared by Java classes and multi-architecture macOS programs.
            return 'javaclass' if struct.unpack_from('>I', data, 4)[0] >= 40 else 'macho'
        if data[:1024].find(b'%PDF-') >= 0:
            return 'pdf'
        if data[:4] in (b'PK\x03\x04', b'PK\x05\x06', b'PK\x07\x08'):
            return self._zip_key(data)
        if data[:8] == self.OLE:
            return 'msi' if (extension in ('.msi', '.msp') or self.INSTALLER_CLASS in data) else 'ole'
        if data[:4] == b'RIFF' and len(data) >= 12:
            return 'webp' if data[8:12] == b'WEBP' else 'riff'
        if data[4:8] == b'ftyp':
            return 'heic' if data[8:12] in self.PICTURE_BRANDS else 'mp4'
        if data[:2] == b'BM' and len(data) >= 26 and data[6:10] == b'\x00\x00\x00\x00':
            return 'bmp'
        if data[:4] == b'\x00\x00\x01\x00' and len(data) >= 22 and 0 < data[4] <= 64 and data[5] == 0:
            return 'ico'
        if data[:2] in (b'\xff\xfb', b'\xff\xf3', b'\xff\xf2', b'\xff\xfa') and extension == '.mp3':
            return 'mp3'
        return self._text_key(data, extension)

    @staticmethod
    def _zip_key(data: bytes) -> str:
        directory = ZipDirectory(data)
        if directory.has('[Content_Types].xml'):
            for folder, key in (('word/', 'word'), ('xl/', 'excel'), ('ppt/', 'powerpoint')):
                if directory.has_folder(folder):
                    return key
        if directory.has('AndroidManifest.xml') and directory.has('classes.dex'):
            return 'apk'
        if directory.has('META-INF/MANIFEST.MF'):
            return 'jar'
        if directory.entries and directory.entries[0].name == 'mimetype':
            kind = directory.read('mimetype', 200)
            if kind.startswith(b'application/epub'):
                return 'epub'
            if kind.startswith(b'application/vnd.oasis.opendocument'):
                return 'odf'
        return 'zip'

    @staticmethod
    def _text_key(data: bytes, extension: str) -> str:
        text = TextSample.read(data, 65536)
        if text is None:
            return 'binary'
        head = text.lstrip()[:4096]
        lowered = head.lower()
        if head.startswith('{'):
            for mark, key in (('"CIPHERSHARE"', 'cshare'), ('"CIPHERSHARE-PUBLIC-KEY"', 'cspub'),
                              ('"CIPHERSHARE-PRIVATE-KEY"', 'cskey')):
                if mark in head:
                    return key
        if '<hta:application' in lowered:
            return 'hta'
        if lowered.startswith('<?xml') or lowered.startswith('<svg'):
            if '<svg' in lowered:
                return 'svg'
            if '<job' in lowered or '<scriptlet' in lowered or ('<package' in lowered and '<script' in lowered):
                return 'wsf'
            if '<html' in lowered:
                return 'html'
            # A script or program name decides how Windows opens the file.
            return FileTypeDetector._by_extension(extension, 'xml')
        if any(mark in lowered for mark in ('<!doctype html', '<html', '<head', '<body', '<script', '<iframe')):
            return FileTypeDetector._by_extension(extension, 'html')
        if lowered.startswith('[internetshortcut]') or '\n[internetshortcut]' in lowered:
            return 'url'
        if lowered.startswith('windows registry editor version') or lowered.startswith('regedit4'):
            return 'reg'
        if head.startswith('#!'):
            first_line = lowered.split('\n', 1)[0]
            return 'python' if 'python' in first_line else 'shell'
        if lowered.startswith('@echo off') or lowered.startswith('@echo on'):
            return 'batch'
        return FileTypeDetector._by_extension(extension, 'text')

    @staticmethod
    def _by_extension(extension: str, otherwise: str) -> str:
        """Text has no magic number: for a script it is the name that makes
        Windows run it, so the name decides."""
        for kind in FileKinds.for_extension(extension):
            if kind.category in ('script', 'shortcut') and kind.key != 'lnk':
                return kind.key
        return otherwise
