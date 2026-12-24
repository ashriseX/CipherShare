"""The answer of an antivirus scan."""
from dataclasses import dataclass, field


@dataclass
class AntivirusResult:
    CLEAN, THREAT, UNAVAILABLE, FAILED = 'clean', 'threat', 'unavailable', 'failed'

    status: str
    engine: str
    threats: list = field(default_factory=list)
    seconds: float = 0.0
    detail: str = ''

    @property
    def found_threat(self) -> bool:
        return self.status == self.THREAT

    def to_dict(self) -> dict:
        return {'status': self.status, 'engine': self.engine, 'threats': list(self.threats),
                'seconds': round(self.seconds, 2), 'detail': self.detail}
