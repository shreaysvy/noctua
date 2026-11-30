"""Three-path kill switch (STOP file, in-memory flag, CLI)."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_STOP_FILE = Path(__file__).resolve().parents[2] / "STOP"


def resolve_stop_file(explicit: str | Path | None = None) -> Path:
    """Resolve the STOP file path from explicit arg, NOCTUA_STOP_FILE, or repo-root STOP."""
    if explicit is not None:
        return Path(explicit).resolve()
    env_path = os.environ.get("NOCTUA_STOP_FILE")
    if env_path:
        return Path(env_path).resolve()
    return DEFAULT_STOP_FILE


class KillSwitchActive(RuntimeError):
    """Raised when an operation is blocked by an active kill switch."""


@dataclass
class KillSwitch:
    """Watches both a STOP file on disk and an in-memory halt flag; fails closed on I/O error."""

    stop_file: Path = field(default_factory=resolve_stop_file)
    _memory_killed: bool = False
    _reason: str | None = None

    def is_active(self) -> bool:
        """Return True if in-memory flag is set, STOP file exists, or checking STOP file fails."""
        if self._memory_killed:
            return True
        try:
            return self.stop_file.exists()
        except OSError as exc:
            self._reason = f"stop_file_check_error: {exc}"
            return True

    @property
    def reason(self) -> str | None:
        """Return the reason for the halt if active."""
        if self._memory_killed:
            return self._reason or "in_memory_kill"
        try:
            if self.stop_file.exists():
                content = self.stop_file.read_text(encoding="utf-8").strip()
                return content or "stop_file_present"
        except OSError as exc:
            return f"stop_file_check_error: {exc}"
        return self._reason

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
