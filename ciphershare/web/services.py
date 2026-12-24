"""The objects the API works with."""
from dataclasses import dataclass, field

from ..engines.engine_registry import EngineRegistry
from ..inspection.defender_scanner import DefenderScanner
from ..inspection.file_inspector import FileInspector
from ..keys.key_store import KeyStore
from ..reporting.activity_log import ActivityLog
from ..sharing.share_host import ShareHost
from .job_runner import JobRunner


@dataclass
class Services:
    """Created once at start-up and handed to every controller."""

    key_store: KeyStore
    share_host: ShareHost
    registry: EngineRegistry = field(default_factory=EngineRegistry)
    log: ActivityLog = field(default_factory=ActivityLog)
    jobs: JobRunner = field(default_factory=JobRunner)
    inspector: FileInspector = field(default_factory=FileInspector)
    antivirus: DefenderScanner = field(default_factory=DefenderScanner)
