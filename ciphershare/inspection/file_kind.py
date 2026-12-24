"""A kind of file, such as "PDF document" or "Windows program"."""
from dataclasses import dataclass


@dataclass(frozen=True)
class FileKind:
    key: str
    label: str
    category: str               # program, script, shortcut, document, archive, image, media, web, text, package, other
    extensions: tuple = ()

    RUNS_CODE = ('program', 'script', 'shortcut')

    @property
    def runs_code(self) -> bool:
        """Opening a file of this kind makes the computer carry out instructions."""
        return self.category in self.RUNS_CODE

    def to_dict(self) -> dict:
        return {'key': self.key, 'label': self.label, 'category': self.category}
