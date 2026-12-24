"""One thing the inspection noticed about a file."""
from dataclasses import dataclass


@dataclass(frozen=True)
class Finding:
    """``topic`` says what the finding is about: the file's NAME, its BEHAVIOUR
    (what it does or can do when opened) or its CONTENT."""

    NAME, BEHAVIOUR, CONTENT = 'name', 'behaviour', 'content'

    severity: str
    title: str
    detail: str = ''
    topic: str = CONTENT

    def to_dict(self) -> dict:
        return {'severity': self.severity, 'title': self.title, 'detail': self.detail, 'topic': self.topic}
