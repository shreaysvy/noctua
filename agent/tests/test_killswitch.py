"""Tests for the three-path kill switch (STOP file, in-memory flag, CLI)."""

from pathlib import Path

import pytest

from noctua.cli import main as cli_main
from noctua.killswitch import KillSwitch, KillSwitchActive


def test_stop_file_halts_and_cli_creates_stop_file(tmp_path: Path) -> None:
    stop_file = tmp_path / "STOP"
    ks = KillSwitch(stop_file=stop_file)

    assert ks.is_active() is False
    ks.assert_not_killed()  # should not raise

    # Simulate `noctua stop --stop-file <path>`
    exit_code = cli_main(["stop", "--stop-file", str(stop_file)])
    assert exit_code == 0
    assert stop_file.exists()
    assert ks.is_active() is True

    with pytest.raises(KillSwitchActive):
        ks.assert_not_killed()


def test_in_memory_kill_flag_halts(tmp_path: Path) -> None:
    ks = KillSwitch(stop_file=tmp_path / "STOP")
    ks.trigger_memory(reason="dashboard_button")
    assert ks.is_active() is True
    with pytest.raises(KillSwitchActive):
        ks.assert_not_killed()

    ks.reset(clear_stop_file=True)
    assert ks.is_active() is False
