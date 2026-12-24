"""How serious a finding is."""


class Severity:
    DANGER = 'danger'       # do not open the file
    WARNING = 'warning'     # be careful: the file can do things when opened
    NOTE = 'note'           # worth knowing, not a sign of harm

    ORDER = (DANGER, WARNING, NOTE)

    @classmethod
    def rank(cls, severity: str) -> int:
        """0 for the most serious."""
        return cls.ORDER.index(severity)
