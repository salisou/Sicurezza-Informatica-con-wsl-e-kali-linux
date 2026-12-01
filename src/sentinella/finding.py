from dataclasses import dataclass, field
from typing import Literal


Status = Literal["ok", "warning", "info", "unknown"]


@dataclass(slots=True)
class Finding:
    check: str
    status: Status
    summary: str
    details: list[str] = field(default_factory=list)
    recommendation: str = ""
