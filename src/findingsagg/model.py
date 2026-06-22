"""Normalized finding model shared across every scanner's output."""
from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


# Common spellings a tool might emit -> canonical Severity.
_ALIASES = {
    "info": Severity.INFO, "informational": Severity.INFO, "note": Severity.INFO,
    "low": Severity.LOW, "minor": Severity.LOW,
    "medium": Severity.MEDIUM, "med": Severity.MEDIUM, "moderate": Severity.MEDIUM, "warning": Severity.MEDIUM,
    "high": Severity.HIGH, "error": Severity.HIGH, "important": Severity.HIGH,
    "critical": Severity.CRITICAL, "crit": Severity.CRITICAL, "severe": Severity.CRITICAL,
}


def parse_severity(value: object) -> Severity:
    """Best-effort mapping of any tool's severity label to a canonical level."""
    if isinstance(value, Severity):
        return value
    if isinstance(value, int) and not isinstance(value, bool):
        return Severity(value) if value in Severity._value2member_map_ else Severity.INFO
    return _ALIASES.get(str(value).strip().lower(), Severity.INFO)


@dataclass(frozen=True)
class Finding:
    source: str
    severity: Severity
    rule_id: str
    message: str
    location: str | None = None

    def key(self) -> tuple:
        """Identity used to de-duplicate findings across inputs."""
        return (self.source, self.rule_id, self.message, self.location)
