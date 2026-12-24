"""Signs of what an Office macro does."""


class MacroSigns:
    """Macro code is stored compressed, but the names it uses stay readable.
    Those names show whether a macro starts by itself and whether it reaches
    outside the document."""

    STARTERS = ('autoopen', 'auto_open', 'autoexec', 'autoclose', 'auto_close', 'document_open',
                'document_close', 'workbook_open', 'workbook_activate', 'documentopen')
    REACHES_OUT = ('shell', 'wscript', 'createobject', 'powershell', 'urldownloadtofile', 'xmlhttp',
                   'winhttp', 'cmd.exe', 'mshta', 'regsvr32', 'adodb.stream')

    @classmethod
    def _present(cls, data: bytes, words) -> list:
        lowered = data.lower()
        return [word for word in words
                if word.encode('ascii') in lowered or word.encode('utf-16-le') in lowered]

    @classmethod
    def report(cls, data: bytes, report, finding_topic) -> None:
        """Add findings about macro code found in ``data``."""
        starters = cls._present(data, cls.STARTERS)
        reaches = cls._present(data, cls.REACHES_OUT)
        if starters and reaches:
            report.danger('Its macro starts by itself and can run programs',
                          'The macro is set to run when the document is opened or closed and uses '
                          f'commands that reach outside the document ({", ".join(reaches[:4])}). This is '
                          'how macro malware works. Do not press "Enable Content".', finding_topic)
        elif starters:
            report.warn('Its macro starts by itself when the document is opened',
                        'It runs as soon as you press "Enable Content", without another click.',
                        finding_topic)
        elif reaches:
            report.warn('Its macro can run programs or reach the internet',
                        f'It uses: {", ".join(reaches[:4])}.', finding_topic)
