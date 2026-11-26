from __future__ import annotations

from dataclasses import asdict, dataclass


@dataclass(frozen=True, slots=True)
class Finding:
    rule: str
    severity: str
    file: str
    job: str
    line: int
    message: str

    def as_dict(self) -> dict:
        return asdict(self)
