"""Base class of the inspectors that read one kind of file."""
from abc import ABC, abstractmethod

from .file_kind import FileKind
from .inspection_report import InspectionReport


class ContentInspector(ABC):
    """Reads a file's bytes and adds what it learns to the report. An inspector
    never opens, runs or unpacks the file to disk."""

    @abstractmethod
    def handles(self, kind: FileKind) -> bool:
        """Whether this inspector knows files of this kind."""

    @abstractmethod
    def inspect(self, data: bytes, report: InspectionReport) -> None:
        """Add properties and findings to ``report``."""
