"""Checking a received file before it is opened.

``FileInspector`` reads a file's real type, the details stored inside it and
what it can do when opened. ``DefenderScanner`` asks the antivirus built into
Windows for its verdict. Neither one opens or runs the file."""
from .antivirus_result import AntivirusResult
from .defender_scanner import DefenderScanner
from .file_inspector import FileInspector
from .file_kind import FileKind
from .file_kinds import FileKinds
from .file_name_inspector import FileNameInspector
from .file_type_detector import FileTypeDetector
from .finding import Finding
from .inspection_report import InspectionReport
from .severity import Severity

__all__ = ['AntivirusResult', 'DefenderScanner', 'FileInspector', 'FileKind', 'FileKinds',
           'FileNameInspector', 'FileTypeDetector', 'Finding', 'InspectionReport', 'Severity']
