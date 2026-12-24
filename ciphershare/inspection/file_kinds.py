"""The kinds of file the inspection knows."""
from .file_kind import FileKind


class FileKinds:
    """A catalogue of file kinds, looked up by key or by file-name extension."""

    _by_key = {}
    _by_extension = {}

    @classmethod
    def add(cls, key, label, category, *extensions):
        kind = FileKind(key, label, category, tuple(extensions))
        cls._by_key[key] = kind
        for extension in extensions:
            cls._by_extension.setdefault(extension, []).append(kind)
        return kind

    @classmethod
    def get(cls, key) -> FileKind:
        return cls._by_key[key]

    @classmethod
    def for_extension(cls, extension) -> tuple:
        """The kinds a file name ending in ``extension`` claims to be."""
        return tuple(cls._by_extension.get(extension.lower(), ()))

    @classmethod
    def extension_runs_code(cls, extension) -> bool:
        return any(kind.runs_code for kind in cls.for_extension(extension))


# programs
FileKinds.add('pe', 'Windows program', 'program', '.exe', '.dll', '.scr', '.com', '.cpl', '.sys', '.ocx',
              '.pif', '.drv', '.efi')
FileKinds.add('msi', 'Windows installer', 'program', '.msi', '.msp')
FileKinds.add('elf', 'Linux program', 'program', '.elf', '.so')
FileKinds.add('macho', 'macOS program', 'program', '.dylib')
FileKinds.add('javaclass', 'Java program', 'program', '.class')
FileKinds.add('jar', 'Java program', 'program', '.jar')
FileKinds.add('apk', 'Android app', 'program', '.apk')
FileKinds.add('dex', 'Android program code', 'program', '.dex')
# scripts
FileKinds.add('batch', 'Windows command script', 'script', '.bat', '.cmd')
FileKinds.add('powershell', 'PowerShell script', 'script', '.ps1', '.psm1')
FileKinds.add('vbscript', 'VBScript script', 'script', '.vbs', '.vbe')
FileKinds.add('jscript', 'JavaScript script', 'script', '.js', '.jse')
FileKinds.add('wsf', 'Windows script file', 'script', '.wsf', '.wsh', '.sct')
FileKinds.add('hta', 'HTML application', 'script', '.hta')
FileKinds.add('python', 'Python script', 'script', '.py', '.pyw')
FileKinds.add('shell', 'shell script', 'script', '.sh', '.bash', '.command')
FileKinds.add('reg', 'Windows registry file', 'script', '.reg')
FileKinds.add('msc', 'management console file', 'script', '.msc')
FileKinds.add('script', 'script', 'script', '.php', '.pl', '.rb')
# shortcuts
FileKinds.add('lnk', 'Windows shortcut', 'shortcut', '.lnk')
FileKinds.add('url', 'internet shortcut', 'shortcut', '.url')
# documents
FileKinds.add('pdf', 'PDF document', 'document', '.pdf')
FileKinds.add('word', 'Word document', 'document', '.docx', '.docm', '.dotx', '.dotm')
FileKinds.add('excel', 'Excel workbook', 'document', '.xlsx', '.xlsm', '.xltx', '.xltm', '.xlsb', '.xlam')
FileKinds.add('powerpoint', 'PowerPoint presentation', 'document', '.pptx', '.pptm', '.ppsx', '.ppsm',
              '.potx', '.potm')
FileKinds.add('ole', 'Office document (older format)', 'document', '.doc', '.dot', '.xls', '.xlt', '.ppt',
              '.pps', '.pot', '.msg', '.vsd', '.pub')
FileKinds.add('rtf', 'Rich Text document', 'document', '.rtf')
FileKinds.add('odf', 'OpenDocument file', 'document', '.odt', '.ods', '.odp')
FileKinds.add('epub', 'e-book', 'document', '.epub')
# archives
FileKinds.add('zip', 'ZIP archive', 'archive', '.zip')
FileKinds.add('rar', 'RAR archive', 'archive', '.rar')
FileKinds.add('7z', '7-Zip archive', 'archive', '.7z')
FileKinds.add('gzip', 'gzip-compressed file', 'archive', '.gz', '.tgz')
FileKinds.add('bzip2', 'bzip2-compressed file', 'archive', '.bz2')
FileKinds.add('xz', 'xz-compressed file', 'archive', '.xz')
FileKinds.add('tar', 'tar archive', 'archive', '.tar')
FileKinds.add('cab', 'Windows cabinet archive', 'archive', '.cab')
FileKinds.add('iso', 'disk image', 'archive', '.iso', '.img', '.vhd', '.vhdx')
# pictures
FileKinds.add('png', 'PNG picture', 'image', '.png')
FileKinds.add('jpeg', 'JPEG picture', 'image', '.jpg', '.jpeg', '.jfif')
FileKinds.add('gif', 'GIF picture', 'image', '.gif')
FileKinds.add('bmp', 'BMP picture', 'image', '.bmp')
FileKinds.add('webp', 'WebP picture', 'image', '.webp')
FileKinds.add('tiff', 'TIFF picture', 'image', '.tif', '.tiff')
FileKinds.add('heic', 'HEIC picture', 'image', '.heic', '.heif')
FileKinds.add('ico', 'icon', 'image', '.ico')
# sound and video
FileKinds.add('mp3', 'MP3 audio', 'media', '.mp3')
FileKinds.add('mp4', 'MP4 video or audio', 'media', '.mp4', '.m4a', '.m4v', '.mov', '.3gp')
FileKinds.add('riff', 'audio or video file', 'media', '.wav', '.avi')
FileKinds.add('ogg', 'Ogg audio', 'media', '.ogg', '.opus', '.oga')
FileKinds.add('flac', 'FLAC audio', 'media', '.flac')
FileKinds.add('matroska', 'video file', 'media', '.mkv', '.webm')
# web pages and text
FileKinds.add('html', 'web page', 'web', '.html', '.htm', '.xhtml', '.mht', '.mhtml')
FileKinds.add('svg', 'SVG picture', 'web', '.svg')
FileKinds.add('xml', 'XML file', 'text', '.xml')
FileKinds.add('text', 'text file', 'text', '.txt', '.csv', '.tsv', '.log', '.md', '.json', '.ini', '.cfg',
              '.yaml', '.yml')
# CipherShare itself
FileKinds.add('cshare', 'CipherShare package', 'package', '.cshare', '.txt', '.json')
# everything else
FileKinds.add('sqlite', 'SQLite database', 'other', '.sqlite', '.db')
FileKinds.add('font', 'font', 'other', '.ttf', '.otf', '.ttc', '.woff', '.woff2')
FileKinds.add('binary', 'unrecognised data', 'other')
FileKinds.add('empty', 'empty file', 'other')
FileKinds.add('cspub', 'CipherShare public key', 'package', '.cspub')
FileKinds.add('cskey', 'CipherShare private key file', 'package', '.cskey')
