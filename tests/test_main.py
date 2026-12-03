"""Tests for main.py."""

import pytest

import netaudit.menu
from main import main
from netaudit.advisories import AdvisoryChanges


@pytest.fixture(autouse=True)
def no_advisory_check(monkeypatch: pytest.MonkeyPatch, tmp_path_factory: pytest.TempPathFactory) -> None:
    """main runs the advisory check at start: answer it here with nothing to download, never from Cisco,
    and an empty advisories folder, never the real ~/.netaudit."""

    def nothing_to_download(folder: object) -> AdvisoryChanges:
        return AdvisoryChanges(changes_data=b"", paths=[], bad_lines=[])

    monkeypatch.setattr(netaudit.menu, "check_advisories", nothing_to_download)
    monkeypatch.setattr(netaudit.menu, "ADVISORIES_FOLDER", tmp_path_factory.mktemp("advisories"))


def test_main_runs_the_menu(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """main starts the menu, and Exit ends it."""
    monkeypatch.setattr("builtins.input", lambda prompt="": "q")
    main()
    out = capsys.readouterr().out
    assert "1. Create project" in out  # the start menu was shown
    assert out.endswith("Bye\n")


@pytest.mark.parametrize("stop", [KeyboardInterrupt, EOFError])
def test_main_ends_cleanly_on_ctrl_c_or_end_of_input(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], stop: type[BaseException]
) -> None:
    """Ctrl+C or end of input says goodbye instead of showing a traceback."""

    def interrupted(prompt: str = "") -> str:
        raise stop

    monkeypatch.setattr("builtins.input", interrupted)
    main()
    assert capsys.readouterr().out.endswith("Bye\n")
