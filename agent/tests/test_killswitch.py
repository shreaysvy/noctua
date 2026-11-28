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


def test_killswitch_reason_reflects_stop_file_content(tmp_path: Path) -> None:
    stop_file = tmp_path / "STOP"
    ks = KillSwitch(stop_file=stop_file)
    ks.trigger_file(reason="operator_emergency_halt")
    assert ks.is_active() is True
    assert ks.reason == "operator_emergency_halt"


def test_killswitch_reset_without_clearing_file_stays_active(tmp_path: Path) -> None:
    stop_file = tmp_path / "STOP"
    ks = KillSwitch(stop_file=stop_file)
    ks.trigger_file(reason="disk_halt")
    ks.trigger_memory(reason="mem_halt")
    ks.reset(clear_stop_file=False)
    assert ks.is_active() is True
    assert stop_file.exists()


def test_cli_stop_default_path_creates_stop_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    exit_code = cli_main(["stop", "--reason", "cli_default"])
    assert exit_code == 0
    assert (tmp_path / "STOP").read_text(encoding="utf-8").strip() == "cli_default"
