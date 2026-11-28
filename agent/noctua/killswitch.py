"""Three-path kill switch (STOP file, in-memory flag, CLI)."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


class KillSwitchActive(RuntimeError):
    """Raised when an operation is blocked by an active kill switch."""


@dataclass
class KillSwitch:
    """Watches both a STOP file on disk and an in-memory halt flag."""

    stop_file: Path = Path("STOP")
    _memory_killed: bool = False
    _reason: str | None = None

    def is_active(self) -> bool:
        """Return True if either the in-memory flag or the STOP file is present."""
        return self._memory_killed or self.stop_file.exists()

    @property
    def reason(self) -> str | None:
        """Return the reason for the halt if active."""
        if self._memory_killed:
            return self._reason or "in_memory_kill"
        if self.stop_file.exists():
            content = self.stop_file.read_text(encoding="utf-8").strip()
            return content or "stop_file_present"
        return None

    def trigger_memory(self, reason: str = "manual_kill") -> None:
        """Engage the in-memory kill switch."""
        self._memory_killed = True
        self._reason = reason

    def trigger_file(self, reason: str = "cli_stop") -> None:
        """Create the STOP file on disk."""
        self.stop_file.parent.mkdir(parents=True, exist_ok=True)
        self.stop_file.write_text(f"{reason}\n", encoding="utf-8")

    def reset(self, *, clear_stop_file: bool = False) -> None:
        """Clear the in-memory flag and optionally remove the STOP file."""
        self._memory_killed = False
        self._reason = None
        if clear_stop_file and self.stop_file.exists():
            self.stop_file.unlink()

    def assert_not_killed(self) -> None:
        """Raise KillSwitchActive if the kill switch is engaged."""
        if self.is_active():
            raise KillSwitchActive(f"Kill switch engaged ({self.reason}).")
