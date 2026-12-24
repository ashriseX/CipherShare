"""Recognising what a script's commands do."""
import re

from .severity import Severity


class ScriptSigns:
    """Reads the text of a script (or of a command line) and names what it
    does: downloading, running other programs, hiding itself, deleting
    backups, switching protection off. Nothing is run.

    The patterns are matched against lower-case text with the usual
    camouflage (carets, backticks, joined-up string pieces) removed."""

    CAMOUFLAGE = re.compile(r"[\^`]|['\"]\s*[+&]\s*['\"]")
    ENCODED = re.compile(r'-e(?:nc(?:odedcommand)?|c)?\s+[a-z0-9+/=]{40,}|from(?:base64)string'
                         r'|certutil(?:\.exe)?\s+[-/]decode')
    OUT_OF_SIGHT = re.compile(r'-w(?:in(?:dowstyle)?)?\s+h(?:id(?:den)?)?\b|\bvbhide\b|-noni\b')
    SAFETY_OFF = re.compile(r'-e(?:xecutionpolicy|p)\s+(?:bypass|unrestricted)'
                            r'|set-executionpolicy\s+(?:bypass|unrestricted)')
    DOWNLOAD = re.compile(r'download(?:string|file|data)|invoke-(?:webrequest|restmethod)|\biwr\b|\birm\b'
                          r'|start-bitstransfer|\bbitsadmin\b|certutil(?:\.exe)?\s+[-/]urlcache'
                          r'|\bcurl(?:\.exe)?\s|\bwget\s|msxml2\.(?:server)?xmlhttp|winhttp\.winhttprequest'
                          r'|url(?:download)tofile|net\.webclient|urllib\.request|requests\.get\b')
    RUN = re.compile(r'\biex\b|invoke-(?:expression|command)|start-process|wscript\.shell'
                     r'|shell\.application|\.shellexecute|\beval\s*\(|\bexecuteglobal\b|\bexecute\s*\('
                     r'|cmd(?:\.exe)?\s+/[ck]\b|\bmshta\b|\brundll32\b|\bregsvr32\b|os\.system'
                     r'|subprocess\.|\bexec\s*\(|\.run\s*\(')
    PERSIST = re.compile(r'currentversion\\+run|schtasks(?:\.exe)?\s+/create|(?:new|register)-scheduledtask'
                         r'|\\start menu\\programs\\startup|shell:startup|new-service\b'
                         r'|\bsc(?:\.exe)?\s+create\b')
    DESTROY = re.compile(r'vssadmin(?:\.exe)?\s+delete\s+shadows|wmic\s+shadowcopy\s+delete'
                         r'|wbadmin\s+delete|recoveryenabled\s+no|\bformat\s+[a-z]:\s*/'
                         r'|\bdel\s+(?:/[a-z]\s+)+[a-z]:\\|\brd\s+/s\s+/q\s+[a-z]:\\'
                         r'|\brm\s+-rf\s+(?:/|~)(?:\s|$)|\bcipher\s+/w')
    PROTECTION_OFF = re.compile(r'(?:set)-mppreference\b[^\n]{0,200}-disable\w+'
                                r'|(?:add)-mppreference\b[^\n]{0,200}-exclusion\w+'
                                r'|disable(?:realtimemonitoring|antispyware)[^\n]{0,60}'
                                r'(?:/d\s+1\b|-value\s+1\b|=\s*1\b|dword:0*1\b)'
                                r'|netsh\s+(?:adv)?firewall\s+[^\n]{0,60}(?:\boff\b|disable)'
                                r'|amsi(?:utils|initfailed)'
                                r'|\bsc(?:\.exe)?\s+(?:stop|delete|config)\s+windefend'
                                r'|taskkill[^\n]{0,60}msmpeng')
    PASSWORDS = re.compile(r'mimi(?:katz|drv)|sekur(?:lsa)|\blsass\b|\\login data\b|logins\.json'
                           r'|wallet\.dat|cookies\.sqlite|netsh\s+wlan\s+[^\n]{0,60}key\s*=\s*clear')
    ACCOUNTS = re.compile(r'net1?\s+user\s+[^\n]{0,80}/add'
                          r'|net1?\s+localgroup\s+administrators\s+[^\n]{0,80}/add|new-localuser')
    CHARACTER_CODES = re.compile(r'\bchrw?\s*\(|\[char\]|fromcharcode')
    NOT_ENCODED = re.compile(r'[^A-Za-z0-9+/]+')
    LONG_ENCODED_RUN = 500

    @classmethod
    def longest_encoded_run(cls, text: str) -> int:
        """Length of the longest unbroken stretch of base64 characters."""
        return max(map(len, cls.NOT_ENCODED.split(text)), default=0)

    @classmethod
    def find(cls, text: str) -> list:
        """(severity, title, explanation) for each thing the commands do."""
        lowered = text.lower()
        plain = cls.CAMOUFLAGE.sub('', lowered)
        signs = []
        downloads, runs = bool(cls.DOWNLOAD.search(plain)), bool(cls.RUN.search(plain))
        if downloads and runs:
            signs.append((Severity.DANGER, 'Downloads something from the internet and runs it',
                          'The commands fetch content from another computer and then start it. This is '
                          'how a small script brings the real malware onto a computer.'))
        elif downloads:
            signs.append((Severity.WARNING, 'Downloads from the internet', ''))
        elif runs:
            signs.append((Severity.NOTE, 'Starts other programs or commands', ''))
        if cls.PROTECTION_OFF.search(plain):
            signs.append((Severity.DANGER, 'Switches off or weakens antivirus or firewall protection',
                          'Honest scripts do not turn protection off before they do their work.'))
        if cls.DESTROY.search(plain):
            signs.append((Severity.DANGER, 'Deletes backups or wipes files',
                          'The commands erase Windows backup copies or whole folders. Ransomware does '
                          'this so that files cannot be restored.'))
        if cls.ENCODED.search(plain):
            signs.append((Severity.WARNING, 'Hides its real commands in encoded text',
                          'Part of the script is stored scrambled and only decoded when it runs, so it '
                          'cannot be read beforehand.'))
        if cls.OUT_OF_SIGHT.search(plain):
            signs.append((Severity.WARNING, 'Runs out of sight, with no window', ''))
        if cls.SAFETY_OFF.search(plain):
            signs.append((Severity.WARNING, 'Overrides PowerShell\'s script safety setting', ''))
        if cls.PERSIST.search(plain):
            signs.append((Severity.WARNING, 'Sets something up to run every time Windows starts',
                          'It adds a start-up entry, a scheduled task or a service.'))
        if cls.PASSWORDS.search(plain):
            signs.append((Severity.WARNING, 'Goes after saved passwords or sign-in data', ''))
        if cls.ACCOUNTS.search(plain):
            signs.append((Severity.WARNING, 'Creates a user account or makes one an administrator', ''))
        if cls._scrambled(text, lowered):
            signs.append((Severity.WARNING, 'Written to be hard to read',
                          'It uses very long encoded runs, character codes or broken-up words. Scripts '
                          'are disguised like this to get past scanners and human readers.'))
        return signs

    @classmethod
    def _scrambled(cls, text: str, lowered: str) -> bool:
        if len(cls.CHARACTER_CODES.findall(lowered)) >= 15:
            return True
        if lowered.count('^') >= 30 and lowered.count('^') * 12 > len(lowered):
            return True
        return cls.longest_encoded_run(text) >= cls.LONG_ENCODED_RUN
