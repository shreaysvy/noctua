"""Tests for the three-path kill switch (STOP file, in-memory flag, CLI)."""

from pathlib import Path

import pytest

from noctua.cli import main as cli_main
from noctua.killswitch import KillSwitch, KillSwitchActive, resolve_stop_file


def test_stop_file_halts_and_cli_creates_stop_file(tmp_path: Path) -> None:
    stop_file = tmp_path / "STOP"
    ks = KillSwitch(stop_file=stop_file)

    assert ks.is_active() is False
    ks.assert_not_killed()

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


def test_stop_file_created_mid_run_halts_next_check(tmp_path: Path) -> None:
    stop_file = tmp_path / "STOP"
    ks = KillSwitch(stop_file=stop_file)
    ks.assert_not_killed()  # Step 1 ok

    stop_file.write_text("mid_run_halt\n", encoding="utf-8")
    with pytest.raises(KillSwitchActive, match="mid_run_halt"):
        ks.assert_not_killed()


def test_cli_and_agent_agree_on_stop_path_from_different_cwd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    shared_stop = tmp_path / "shared" / "STOP"
    monkeypatch.setenv("NOCTUA_STOP_FILE", str(shared_stop))

    cwd_a = tmp_path / "dir_a"
    cwd_b = tmp_path / "dir_b"
    cwd_a.mkdir()
    cwd_b.mkdir()

    monkeypatch.chdir(cwd_a)
    ks = KillSwitch()
    assert ks.stop_file == shared_stop.resolve()
    assert ks.is_active() is False

    monkeypatch.chdir(cwd_b)
    assert resolve_stop_file() == shared_stop.resolve()
    exit_code = cli_main(["stop", "--reason", "cross_cwd"])
    assert exit_code == 0

    monkeypatch.chdir(cwd_a)
    assert ks.is_active() is True
    assert ks.reason == "cross_cwd"


def test_killswitch_fails_closed_on_file_check_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ks = KillSwitch(stop_file=tmp_path / "STOP")

    def boom(self: Path) -> bool:
        raise PermissionError("simulated I/O failure")

    monkeypatch.setattr(Path, "exists", boom)
    assert ks.is_active() is True
    with pytest.raises(KillSwitchActive):
        ks.assert_not_killed()
