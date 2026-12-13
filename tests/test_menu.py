"""Tests for netaudit/menu.py."""

import shutil
from datetime import datetime
from pathlib import Path

import pytest

import netaudit.menu
import netaudit.scans.scans
from conftest import PROJECT_PASSWORD
from netaudit.advisories import AdvisoryChanges, build_index
from netaudit.findings import Finding, Severity
from netaudit.menu import Menu, is_safe_folder_name, make_printable
from netaudit.host import Host
from netaudit.log import LogCategory, LogEntry, LogLevel
from netaudit.project import Project, ProjectConfig
from netaudit.scans.scans import StaticScan


def fake_input(monkeypatch: pytest.MonkeyPatch, answers: list[str]) -> None:
    """Make input() return these answers one by one, as if the user typed them."""
    remaining = iter(answers)
    monkeypatch.setattr("builtins.input", lambda prompt="": next(remaining))


class ConnectivityRecorder:
    """Stands in for the network in every menu test: records each check and answers without connecting."""

    def __init__(self) -> None:
        """No checks yet, every host OK, no error."""
        self.calls: list[object] = []  # the confirm function each check got
        self.failing: dict[str, str] = {}  # IP -> the reason that host fails
        self.error: Exception | None = None  # raised by the check instead of answering

    def check(self, project: Project, confirm_host_key: object) -> None:
        """Record the call, then fill project.connectivity like Project.check_connectivity."""
        self.calls.append(confirm_host_key)
        if self.error is not None:
            raise self.error
        project.connectivity = {host.ip: self.failing.get(host.ip) for host in project.hosts}


@pytest.fixture(autouse=True)
def connectivity(monkeypatch: pytest.MonkeyPatch) -> ConnectivityRecorder:
    """Replace Project.check_connectivity in every test here, so no test ever connects to anything."""
    recorder = ConnectivityRecorder()
    # A lambda set on the class is a method: Python passes the project as its first argument
    monkeypatch.setattr(Project, "check_connectivity", lambda project, confirm: recorder.check(project, confirm))
    return recorder


def fake_getpass(monkeypatch: pytest.MonkeyPatch, passwords: list[str]) -> None:
    """Make the menu's getpass() return these passwords one by one, as if the user typed them."""
    remaining = iter(passwords)
    monkeypatch.setattr("netaudit.menu.getpass", lambda prompt="": next(remaining))


@pytest.fixture(autouse=True)
def project_password_answer(fast_argon2: None, monkeypatch: pytest.MonkeyPatch) -> None:
    """Every getpass answers the test project's password, unless a test calls fake_getpass itself.

    So creating asks it twice and gets the same password, and loading gets the right one.
    fast_argon2 (conftest.py) keeps the projects these tests create fast."""
    monkeypatch.setattr("netaudit.menu.getpass", lambda prompt="": PROJECT_PASSWORD)


class FakeCisco:
    """Stands in for Cisco in every menu test: check_advisories and update_advisories without the internet.

    By default nothing is to download and the folder has an (empty) index.json, so run() asks nothing."""

    def __init__(self, folder: Path) -> None:
        """Nothing to download, no errors, no calls yet."""
        self.folder = folder
        self.changes = AdvisoryChanges(changes_data=b"", paths=[], bad_lines=[])  # what the check finds
        self.check_error: Exception | None = None  # raised by the check instead of answering
        self.update_error: Exception | None = None  # raised by the update instead of downloading
        self.updates: list[AdvisoryChanges] = []  # what each update got
        self.progress: object = None  # the progress function the last update got

    def check(self, folder: Path) -> AdvisoryChanges:
        """Return self.changes, as check_advisories would, or raise check_error."""
        assert folder == self.folder  # the menu must use the advisories folder
        if self.check_error is not None:
            raise self.check_error
        return self.changes

    def update(self, folder: Path, changes: AdvisoryChanges, progress: object = None) -> None:
        """Record the call and build index.json from what is in folder/csaf, or raise update_error."""
        self.updates.append(changes)
        self.progress = progress  # the progress function the menu passed
        if self.update_error is not None:
            raise self.update_error
        changes.skipped = build_index(folder)


@pytest.fixture(autouse=True)
def fake_cisco(monkeypatch: pytest.MonkeyPatch, tmp_path_factory: pytest.TempPathFactory) -> FakeCisco:
    """Every test here: advisory data in an empty temporary folder with an empty index, never the real
    ~/.netaudit, and never a download from Cisco. Its own folder, not in tmp_path: many tests check that
    nothing was created there."""
    folder = tmp_path_factory.mktemp("advisories")
    build_index(folder)  # index.json with no advisories
    cisco = FakeCisco(folder)
    monkeypatch.setattr(netaudit.menu, "ADVISORIES_FOLDER", folder)
    monkeypatch.setattr(netaudit.menu, "check_advisories", cisco.check)
    monkeypatch.setattr(netaudit.menu, "update_advisories", cisco.update)
    return cisco


def test_choosing_exit_ends_the_menu(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """Exit stops run and says goodbye."""
    fake_input(monkeypatch, ["q"])
    Menu().run()
    out = capsys.readouterr().out
    assert "1. Create project" in out
    assert out.endswith("Bye\n")


@pytest.mark.parametrize("bad", ["3", "9", "0", "abc", "quit", "1.0", "²"])
def test_invalid_choice_shows_the_menu_again(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], bad: str
) -> None:
    """Anything but a listed number is refused on stderr, and the start menu is shown again."""
    fake_input(monkeypatch, [bad, "q"])
    Menu().run()
    captured = capsys.readouterr()
    assert "Please type 1, 2 or q." in captured.err
    assert captured.out.count("Start menu") == 2


def test_choice_may_have_spaces(monkeypatch: pytest.MonkeyPatch) -> None:
    """Spaces around the number don't matter."""
    fake_input(monkeypatch, [" q "])
    assert Menu().start_menu() is False


@pytest.mark.parametrize("choice, action", [("1", "create_project_menu"), ("2", "load_project_menu")])
def test_choice_calls_its_action(monkeypatch: pytest.MonkeyPatch, choice: str, action: str) -> None:
    """Each start menu choice calls its own method, and the menu continues afterwards."""
    called = []
    monkeypatch.setattr(Menu, action, lambda self: called.append(action))
    fake_input(monkeypatch, [choice])
    assert Menu().start_menu() is True
    assert called == [action]


def test_ask_strips_spaces_and_asks_again_when_empty(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """An empty or blank answer is refused, a real one comes back without spaces."""
    fake_input(monkeypatch, ["", "   ", "  office  "])
    assert Menu().ask("Name: ") == "office"
    assert capsys.readouterr().err.count("Please type a value.") == 2


def test_error_from_an_action_is_shown_and_the_menu_continues(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A ValueError from an action is printed to stderr, not raised, and the menu runs on."""
    calls = iter([ValueError("bad value"), False])

    def fake_start_menu(self: Menu) -> bool:
        result = next(calls)
        if isinstance(result, Exception):
            raise result
        return result

    monkeypatch.setattr(Menu, "start_menu", fake_start_menu)
    Menu().run()
    captured = capsys.readouterr()
    assert "Error: bad value" in captured.err
    assert captured.out.endswith("Bye\n")


def test_new_menu_has_no_project() -> None:
    """The start menu begins without an open project."""
    assert Menu().project is None


def test_capital_q_also_exits(monkeypatch: pytest.MonkeyPatch) -> None:
    """Exit works with Q as well as q."""
    fake_input(monkeypatch, ["Q"])
    assert Menu().start_menu() is False


def test_create_project_with_defaults(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    """Name, location and Enter three times create the project with default settings, then q closes it."""
    fake_input(monkeypatch, ["office", str(tmp_path), "", "", "", "q"])
    menu = Menu()
    menu.create_project_menu()
    config = Project.load(tmp_path / "office", PROJECT_PASSWORD).config
    assert (config.name, config.ssh_port, config.ssh_timeout) == ("office", 22, 10)
    assert config.accept_unknown_host_keys is False  # Enter means no
    out = capsys.readouterr().out
    assert "There is no way to recover a lost project password." in out
    assert "Project: office (0 hosts)" in out
    assert menu.project is None  # closed


def test_create_project_with_own_settings(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Typed answers replace the defaults."""
    fake_input(monkeypatch, ["lab", str(tmp_path), "2222", "30", " Y ", "q"])
    Menu().create_project_menu()
    config = Project.load(tmp_path / "lab", PROJECT_PASSWORD).config
    assert (config.ssh_port, config.ssh_timeout, config.accept_unknown_host_keys) == (2222, 30, True)


def test_create_project_with_a_bad_trust_answer_creates_nothing(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Only y, n or Enter is accepted, and no folder is made otherwise."""
    fake_input(monkeypatch, ["office", str(tmp_path), "", "", "yes"])
    with pytest.raises(ValueError, match="is not y or n"):
        Menu().create_project_menu()
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("password", ["", "short", "elevenchars"])
def test_create_project_with_a_short_password_creates_nothing(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, password: str
) -> None:
    """A project password needs at least 12 characters, and nothing is created with a shorter one."""
    fake_input(monkeypatch, ["office", str(tmp_path), "", "", ""])
    fake_getpass(monkeypatch, [password, password])
    with pytest.raises(ValueError, match="at least 12 characters"):
        Menu().create_project_menu()
    assert list(tmp_path.iterdir()) == []


def test_create_project_with_exactly_12_characters_works(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """12 is the limit, so it is accepted, and that password opens the project."""
    fake_input(monkeypatch, ["office", str(tmp_path), "", "", "", "q"])
    fake_getpass(monkeypatch, ["twelve-chars", "twelve-chars"])
    Menu().create_project_menu()
    assert Project.load(tmp_path / "office", "twelve-chars").config.name == "office"


def test_create_project_with_passwords_that_dont_match_creates_nothing(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The second password must be the same as the first, so a typo can't lock the project for good."""
    fake_input(monkeypatch, ["office", str(tmp_path), "", "", ""])
    fake_getpass(monkeypatch, [PROJECT_PASSWORD, PROJECT_PASSWORD + "x"])
    with pytest.raises(ValueError, match="The passwords don't match"):
        Menu().create_project_menu()
    assert list(tmp_path.iterdir()) == []


def test_create_project_never_shows_the_password(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    """The project password isn't printed, and no file in the project contains it."""
    fake_input(monkeypatch, ["office", str(tmp_path), "", "", "", "q"])
    Menu().create_project_menu()
    captured = capsys.readouterr()
    assert PROJECT_PASSWORD not in captured.out + captured.err
    for file in (tmp_path / "office").rglob("*"):
        if file.is_file():
            assert PROJECT_PASSWORD.encode("utf-8") not in file.read_bytes()


def test_create_project_from_the_start_menu(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    """Closing the new project returns to the start menu."""
    fake_input(monkeypatch, ["1", "office", str(tmp_path), "", "", "", "q", "q"])
    Menu().run()
    out = capsys.readouterr().out
    assert out.count("Start menu") == 2
    assert out.endswith("Bye\n")


@pytest.mark.parametrize("name", ["../evil", "a:b", "CON", "nul", "a/b", "a\b", "a.b", "what?", "x" * 65])
def test_create_project_with_unsafe_name_creates_nothing(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, name: str
) -> None:
    """A name that isn't a safe folder name is refused before anything is asked or created."""
    fake_input(monkeypatch, [name])
    with pytest.raises(ValueError):
        Menu().create_project_menu()
    assert list(tmp_path.iterdir()) == []


def test_create_project_in_missing_location_raises(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """The location must already exist, so a typo doesn't create folders somewhere unexpected."""
    fake_input(monkeypatch, ["office", str(tmp_path / "missing")])
    with pytest.raises(ValueError):
        Menu().create_project_menu()
    assert not (tmp_path / "missing").exists()


@pytest.mark.parametrize("port", ["abc", "70000", "0", "-22", "2.5"])
def test_create_project_with_bad_port_creates_nothing(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, port: str
) -> None:
    """A port that isn't a whole number from 1 to 65535 is refused, and no folder is made."""
    fake_input(monkeypatch, ["office", str(tmp_path), port, "", ""])
    with pytest.raises(ValueError):
        Menu().create_project_menu()
    assert list(tmp_path.iterdir()) == []


def test_create_project_over_an_existing_one_raises(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """An existing project folder is never overwritten."""
    Project.create(tmp_path / "office", ProjectConfig("office", ssh_port=2222), PROJECT_PASSWORD)
    fake_input(monkeypatch, ["office", str(tmp_path), "", "", ""])
    with pytest.raises(FileExistsError):
        Menu().create_project_menu()
    assert Project.load(tmp_path / "office", PROJECT_PASSWORD).config.ssh_port == 2222


def test_create_error_is_shown_and_start_menu_continues(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A bad answer while creating shows an error on stderr, then the start menu again."""
    fake_input(monkeypatch, ["1", "../evil", "q"])
    Menu().run()
    captured = capsys.readouterr()
    assert "Error:" in captured.err
    assert captured.out.count("Start menu") == 2


def test_project_menu_refuses_other_choices(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    """Only the listed choices work in the project menu."""
    menu = Menu()
    menu.project = Project.create(tmp_path / "office", ProjectConfig("office"), PROJECT_PASSWORD)
    fake_input(monkeypatch, ["6", "q"])
    menu.project_menu()
    assert "Please type 1, 2, 3, 4, 5 or q." in capsys.readouterr().err
    assert menu.project is None


@pytest.mark.parametrize("answer, expected", [("", 22), ("  ", 22), ("2222", 2222), (" 15 ", 15)])
def test_ask_number_gives_default_or_number(monkeypatch: pytest.MonkeyPatch, answer: str, expected: int) -> None:
    """Enter gives the default, a whole number gives that number."""
    fake_input(monkeypatch, [answer])
    assert Menu().ask_number("Port: ", 22) == expected


@pytest.mark.parametrize("answer", ["abc", "-1", "1.5", "²", "1e3"])
def test_ask_number_refuses_anything_else(monkeypatch: pytest.MonkeyPatch, answer: str) -> None:
    """Only plain digits are a number."""
    fake_input(monkeypatch, [answer])
    with pytest.raises(ValueError):
        Menu().ask_number("Port: ", 22)


@pytest.mark.parametrize("name", ["office", "Västerås lab", "lab_2", "core-net", "x" * 64])
def test_safe_folder_names(name: str) -> None:
    """Letters (also non-English), digits, spaces, - and _ are fine."""
    assert is_safe_folder_name(name)


@pytest.mark.parametrize("name", ["", " office", "office ", "..", "a.b", "C:", "a/b", "COM1", "lpt9", "x" * 65])
def test_unsafe_folder_names(name: str) -> None:
    """Path parts, dots, colons, reserved Windows names and edge spaces are refused."""
    assert not is_safe_folder_name(name)


@pytest.fixture
def saved(tmp_path: Path) -> Project:
    """A project on disk with one host, ready to be loaded."""
    project = Project.create(tmp_path / "office", ProjectConfig("office"), PROJECT_PASSWORD)
    project.add_host(Host("192.0.2.11", "auditor", "fake-login"))
    return project


def test_load_project_and_close_it(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], saved: Project
) -> None:
    """Loading shows the project and its hosts, then q closes it."""
    fake_input(monkeypatch, [str(saved.path), "q"])
    menu = Menu()
    menu.load_project_menu()
    out = capsys.readouterr().out
    assert "Loaded project 'office' (1 hosts)" in out
    assert "Project: office (1 hosts)" in out
    assert menu.project is None


def test_load_project_from_the_start_menu(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], saved: Project
) -> None:
    """Closing the loaded project returns to the start menu."""
    fake_input(monkeypatch, ["2", str(saved.path), "q", "q"])
    Menu().run()
    out = capsys.readouterr().out
    assert out.count("Start menu") == 2
    assert out.endswith("Bye\n")


def test_show_hosts_without_hosts(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    """An empty project says so instead of printing an empty table."""
    menu = Menu()
    menu.project = Project.create(tmp_path / "office", ProjectConfig("office"), PROJECT_PASSWORD)
    menu.show_hosts([])
    out = capsys.readouterr().out
    assert "No hosts yet." in out
    assert "IP" not in out


def test_show_hosts_never_shows_passwords(capsys: pytest.CaptureFixture[str], saved: Project) -> None:
    """Each host is a row with - for what isn't read yet, and no password appears anywhere."""
    saved.add_host(Host("192.0.2.12", "admin", "fake-login-2", hostname="SW2", enable_password="fake-enable",
                        privilege_level=15))
    menu = Menu()
    menu.project = saved
    menu.show_hosts(["192.0.2.11", "192.0.2.12"])
    captured = capsys.readouterr()
    lines = captured.out.splitlines()
    assert lines[1].split() == ["#", "IP", "Username", "Hostname", "Privilege", "Enable", "password", "Connected"]
    assert lines[2].split() == ["1", "192.0.2.11", "auditor", "-", "-", "not", "set", "not", "checked"]
    assert lines[3].split() == ["2", "192.0.2.12", "admin", "SW2", "15", "set", "not", "checked"]
    for password in ["fake-login", "fake-enable"]:  # fake-login is also part of fake-login-2
        assert password not in captured.out + captured.err


def test_project_menu_shows_hosts(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], saved: Project
) -> None:
    """Choice 1 shows the hosts, then the project menu comes back."""
    fake_input(monkeypatch, [str(saved.path), "1", "q"])
    Menu().load_project_menu()
    out = capsys.readouterr().out
    assert "192.0.2.11" in out
    assert out.count("Project: office") == 2


def test_add_host_saves_it(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], saved: Project
) -> None:
    """The new host is added and saved, and the password is never printed."""
    fake_input(monkeypatch, ["192.0.2.20", "admin"])
    fake_getpass(monkeypatch, ["fake-new-login", ""])
    menu = Menu()
    menu.project = saved
    menu.add_host_menu()
    captured = capsys.readouterr()
    assert "Added host 192.0.2.20" in captured.out
    assert "fake-new-login" not in captured.out + captured.err
    reloaded = Project.load(saved.path, PROJECT_PASSWORD)
    assert reloaded.hosts[-1] == Host("192.0.2.20", "admin", "fake-new-login")


@pytest.mark.parametrize(
    "answers, password, message",
    [
        (["192.0.2.999", "admin"], "fake-new-login", "Invalid IPv4 address"),
        (["192.0.2.11", "admin"], "fake-new-login", "already exists"),  # the IP of the saved host
        (["192.0.2.20", "admin"], "", "SSH password cannot be empty"),
    ],
)
def test_add_host_with_a_bad_answer_adds_nothing(
    monkeypatch: pytest.MonkeyPatch, saved: Project, answers: list[str], password: str, message: str
) -> None:
    """A bad answer raises a clear ValueError, and the project and hosts.enc keep only the saved host."""
    fake_input(monkeypatch, answers)
    fake_getpass(monkeypatch, [password, ""])
    menu = Menu()
    menu.project = saved
    with pytest.raises(ValueError, match=message):
        menu.add_host_menu()
    assert len(saved.hosts) == 1
    assert len(Project.load(saved.path, PROJECT_PASSWORD).hosts) == 1


def test_add_host_with_an_enable_password_saves_it(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], saved: Project
) -> None:
    """A typed enable password is stored with the host and never printed."""
    fake_input(monkeypatch, ["192.0.2.20", "admin"])
    fake_getpass(monkeypatch, ["fake-new-login", "fake-new-enable"])
    menu = Menu()
    menu.project = saved
    menu.add_host_menu()
    captured = capsys.readouterr()
    assert "fake-new-enable" not in captured.out + captured.err
    reloaded = Project.load(saved.path, PROJECT_PASSWORD)
    assert reloaded.hosts[-1] == Host("192.0.2.20", "admin", "fake-new-login", enable_password="fake-new-enable")


def test_add_host_without_an_enable_password_stores_none(
    monkeypatch: pytest.MonkeyPatch, saved: Project
) -> None:
    """Enter at the enable password means the host has none: None, not an empty string."""
    fake_input(monkeypatch, ["192.0.2.20", "admin"])
    fake_getpass(monkeypatch, ["fake-new-login", ""])
    menu = Menu()
    menu.project = saved
    menu.add_host_menu()
    assert Project.load(saved.path, PROJECT_PASSWORD).hosts[-1].enable_password is None


def test_add_host_with_a_line_break_in_the_enable_password_adds_nothing(
    monkeypatch: pytest.MonkeyPatch, saved: Project
) -> None:
    """A control character in the enable password is refused, and the message doesn't show the password."""
    fake_input(monkeypatch, ["192.0.2.20", "admin"])
    fake_getpass(monkeypatch, ["fake-new-login", "fake-enable\nreload"])
    menu = Menu()
    menu.project = saved
    with pytest.raises(ValueError, match="Enable password contains a control character") as error:
        menu.add_host_menu()
    assert "fake-enable" not in str(error.value)
    assert len(Project.load(saved.path, PROJECT_PASSWORD).hosts) == 1


def test_error_in_project_menu_keeps_the_project_open(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], saved: Project
) -> None:
    """A bad IP shows an error and the project menu again, without showing the password."""
    fake_input(monkeypatch, ["2", "999.0.0.1", "admin", "", "q"])
    fake_getpass(monkeypatch, ["fake-new-login", ""])
    menu = Menu()
    menu.project = saved
    menu.project_menu()
    captured = capsys.readouterr()
    assert "Error: Invalid IPv4 address" in captured.err
    assert "fake-new-login" not in captured.out + captured.err
    assert captured.out.count("Project: office") == 2


@pytest.fixture
def two_hosts(saved: Project) -> Menu:
    """A menu with the saved project open, now with two hosts: 1 is 192.0.2.11, 2 is 192.0.2.12."""
    saved.add_host(Host("192.0.2.12", "admin", "fake-login-2"))
    menu = Menu()
    menu.project = saved
    return menu


def test_choose_host_returns_the_host_with_that_number(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], two_hosts: Menu
) -> None:
    """The hosts are shown, and the number picks that IP from the list it was given."""
    fake_input(monkeypatch, ["2"])
    assert two_hosts.choose_host(["192.0.2.11", "192.0.2.12"]) == "192.0.2.12"
    assert "192.0.2.11" in capsys.readouterr().out


def test_choose_host_numbers_follow_the_list_it_gets(monkeypatch: pytest.MonkeyPatch, two_hosts: Menu) -> None:
    """Given only the second IP, 1 picks it, and 2 is out of range."""
    fake_input(monkeypatch, ["1"])
    assert two_hosts.choose_host(["192.0.2.12"]) == "192.0.2.12"
    fake_input(monkeypatch, ["2"])
    with pytest.raises(ValueError, match="is not a host number from 1 to 1"):
        two_hosts.choose_host(["192.0.2.12"])


def test_choose_host_can_pick_an_ip_not_in_the_project(monkeypatch: pytest.MonkeyPatch, two_hosts: Menu) -> None:
    """An IP with no host in the project (from an old scan) can still be picked."""
    fake_input(monkeypatch, ["1"])
    assert two_hosts.choose_host(["192.0.2.99"]) == "192.0.2.99"


def test_choose_host_q_returns_none(monkeypatch: pytest.MonkeyPatch, two_hosts: Menu) -> None:
    """q (any case) means no host."""
    fake_input(monkeypatch, ["Q"])
    assert two_hosts.choose_host(["192.0.2.11", "192.0.2.12"]) is None


@pytest.mark.parametrize("number", ["0", "3", "-1", "abc", "²", "1.0"])
def test_choose_host_refuses_a_number_not_in_the_list(
    monkeypatch: pytest.MonkeyPatch, two_hosts: Menu, number: str
) -> None:
    """0 would be index -1 (the last host): only numbers shown in the list are accepted."""
    fake_input(monkeypatch, [number])
    with pytest.raises(ValueError, match="is not a host number from 1 to 2"):
        two_hosts.choose_host(["192.0.2.11", "192.0.2.12"])


def test_remove_host_by_number(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], two_hosts: Menu
) -> None:
    """Number 2 removes the second host in the list, after y, and hosts.enc no longer has it."""
    fake_input(monkeypatch, ["2", "y"])
    two_hosts.remove_host_menu()
    assert "Removed host 192.0.2.12" in capsys.readouterr().out
    assert [host.ip for host in two_hosts.project.hosts] == ["192.0.2.11"]
    assert [host.ip for host in Project.load(two_hosts.project.path, PROJECT_PASSWORD).hosts] == ["192.0.2.11"]


@pytest.mark.parametrize("confirm", ["", "n", "N"])
def test_remove_host_keeps_it_unless_confirmed(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], two_hosts: Menu, confirm: str
) -> None:
    """Enter or n at the confirmation removes nothing."""
    fake_input(monkeypatch, ["1", confirm])
    two_hosts.remove_host_menu()
    assert "Nothing removed." in capsys.readouterr().out
    assert len(Project.load(two_hosts.project.path, PROJECT_PASSWORD).hosts) == 2


def test_remove_host_q_goes_back(monkeypatch: pytest.MonkeyPatch, two_hosts: Menu) -> None:
    """q at the number question removes nothing and asks nothing more."""
    fake_input(monkeypatch, ["q"])
    two_hosts.remove_host_menu()
    assert len(two_hosts.project.hosts) == 2


@pytest.mark.parametrize("number", ["0", "3", "-1", "abc", "²", "1.0"])
def test_remove_host_with_a_bad_number_removes_nothing(
    monkeypatch: pytest.MonkeyPatch, two_hosts: Menu, number: str
) -> None:
    """Only a number shown in the list is accepted."""
    fake_input(monkeypatch, [number])
    with pytest.raises(ValueError, match="is not a host number from 1 to 2"):
        two_hosts.remove_host_menu()
    assert len(two_hosts.project.hosts) == 2


def test_remove_host_with_a_bad_confirmation_removes_nothing(monkeypatch: pytest.MonkeyPatch, two_hosts: Menu) -> None:
    """Anything but y, n or Enter at the confirmation is refused."""
    fake_input(monkeypatch, ["1", "yes"])
    with pytest.raises(ValueError, match="is not y or n"):
        two_hosts.remove_host_menu()
    assert len(two_hosts.project.hosts) == 2


def test_remove_host_without_hosts(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    """An empty project says there is nothing to remove, without asking anything."""
    menu = Menu()
    menu.project = Project.create(tmp_path / "office", ProjectConfig("office"), PROJECT_PASSWORD)
    menu.remove_host_menu()  # no fake_input: asking would fail the test
    assert "No hosts to remove." in capsys.readouterr().out


def test_project_menu_removes_hosts(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], two_hosts: Menu
) -> None:
    """Choice 3 removes a host, then the project menu comes back with one host fewer."""
    fake_input(monkeypatch, ["3", "1", "y", "q"])
    two_hosts.project_menu()
    out = capsys.readouterr().out
    assert "Project: office (2 hosts)" in out
    assert "Project: office (1 hosts)" in out


def test_load_with_the_wrong_password_shows_an_error_and_returns(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], saved: Project
) -> None:
    """A wrong password is an error on stderr, then the start menu, with no project open."""
    fake_input(monkeypatch, ["2", str(saved.path), "q"])
    fake_getpass(monkeypatch, ["wrong-fake-password"])
    menu = Menu()
    menu.run()
    captured = capsys.readouterr()
    assert "Error: Wrong password, or the file is damaged" in captured.err
    assert "wrong-fake-password" not in captured.out + captured.err
    assert captured.out.count("Start menu") == 2
    assert menu.project is None


def test_load_missing_folder_raises(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """A path that isn't a folder is refused with a clear message."""
    fake_input(monkeypatch, [str(tmp_path / "missing")])
    with pytest.raises(ValueError, match="is not a folder"):
        Menu().load_project_menu()


def test_load_folder_that_is_not_a_project_raises(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """A folder without config.enc isn't a project, and nothing is created in it."""
    fake_input(monkeypatch, [str(tmp_path)])
    with pytest.raises(ValueError, match="is not a netaudit project"):
        Menu().load_project_menu()
    assert list(tmp_path.iterdir()) == []


def test_load_damaged_project_shows_the_file_and_returns(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], saved: Project
) -> None:
    """A damaged hosts.enc shows an error naming the file, then the start menu, with no project open."""
    (saved.path / "hosts.enc").write_text("broken", encoding="utf-8")
    fake_input(monkeypatch, ["2", str(saved.path), "q"])
    menu = Menu()
    menu.run()
    captured = capsys.readouterr()
    assert "hosts.enc is damaged" in captured.err
    assert captured.out.count("Start menu") == 2
    assert menu.project is None


def test_missing_folders_can_be_created(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], saved: Project
) -> None:
    """Choice 1 creates the missing folders, then the project menu opens."""
    (saved.path / "scans").rmdir()
    fake_input(monkeypatch, [str(saved.path), "1", "q"])
    Menu().load_project_menu()
    out = capsys.readouterr().out
    assert "These project folders are missing: scans" in out
    assert "Project: office" in out
    assert (saved.path / "scans").is_dir()


def test_missing_folders_can_be_left_missing(monkeypatch: pytest.MonkeyPatch, saved: Project) -> None:
    """Choice 2 opens the project without creating anything."""
    (saved.path / "scans").rmdir()
    (saved.path / "configs").rmdir()
    fake_input(monkeypatch, [str(saved.path), "2", "q"])
    Menu().load_project_menu()
    assert not (saved.path / "scans").exists()
    assert not (saved.path / "configs").exists()


def test_missing_folders_q_closes_the_project(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], saved: Project
) -> None:
    """q in the missing-folders question closes the project without opening the project menu."""
    (saved.path / "scans").rmdir()
    fake_input(monkeypatch, [str(saved.path), "x", "q"])
    menu = Menu()
    menu.load_project_menu()
    captured = capsys.readouterr()
    assert "Please type 1, 2 or q." in captured.err
    assert "Project: office" not in captured.out
    assert menu.project is None


@pytest.mark.parametrize("text", ["", "Added host 192.0.2.20", "Projekt 'kontor' öppnat", r"C:\Users"])
def test_make_printable_keeps_printable_text(text: str) -> None:
    """Printable text, also outside English and with backslashes, comes back unchanged."""
    assert make_printable(text) == text


@pytest.mark.parametrize(
    "text, expected",
    [
        ("line 1\nline 2", r"line 1\nline 2"),
        ("a\tb", r"a\tb"),
        ("\x1b[31mred", r"\x1b[31mred"),
        ("end\r", r"end\r"),
    ],
)
def test_make_printable_escapes_control_characters(text: str, expected: str) -> None:
    """Control characters are shown as escape codes, so the result is one line without control codes."""
    assert make_printable(text) == expected


ROWS = ["row 1", "row 2", "row 3", "row 4", "row 5"]


def test_print_as_pages_on_one_page_asks_nothing(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Rows that fit on one page are all printed. No fake_input: if it asked, the real input() would fail."""
    monkeypatch.setattr("netaudit.menu.PAGE_SIZE", 2)
    Menu().print_as_pages("HEADER", ROWS[:2])
    assert capsys.readouterr().out == "HEADER\nrow 1\nrow 2\n"


def test_print_as_pages_enter_shows_every_page(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Enter after each page shows all rows, with the header on every page and no question after the last."""
    monkeypatch.setattr("netaudit.menu.PAGE_SIZE", 2)
    fake_input(monkeypatch, ["", ""])
    Menu().print_as_pages("HEADER", ROWS)
    out = capsys.readouterr().out
    for row in ROWS:
        assert row in out
    assert out.count("HEADER") == 3


def test_print_as_pages_q_stops_early(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """q after the first page goes back without showing the rest."""
    monkeypatch.setattr("netaudit.menu.PAGE_SIZE", 2)
    fake_input(monkeypatch, ["Q"])
    Menu().print_as_pages("HEADER", ROWS)
    out = capsys.readouterr().out
    assert "row 2" in out
    assert "row 3" not in out


def test_print_as_pages_bad_answer_asks_again(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Another answer shows an error and asks again on the same page."""
    monkeypatch.setattr("netaudit.menu.PAGE_SIZE", 2)
    fake_input(monkeypatch, ["x", "q"])
    Menu().print_as_pages("HEADER", ROWS)
    captured = capsys.readouterr()
    assert "Please press Enter or type q." in captured.err
    assert captured.out.count("HEADER") == 1
    assert "row 3" not in captured.out


def test_print_as_pages_without_rows_prints_nothing(capsys: pytest.CaptureFixture[str]) -> None:
    """An empty list prints nothing, not even the header."""
    Menu().print_as_pages("HEADER", [])
    assert capsys.readouterr().out == ""


def test_show_log_without_entries(capsys: pytest.CaptureFixture[str]) -> None:
    """An empty list says so instead of printing an empty table."""
    Menu().show_log([])
    assert capsys.readouterr().out == "\nNo log entries to show.\n"


def test_show_log_in_the_order_given(capsys: pytest.CaptureFixture[str], saved: Project) -> None:
    """The entries are shown in the order of the list, with their number, level and category."""
    Menu().show_log(saved.log.entries)
    out = capsys.readouterr().out
    created = out.index("Project created")
    added = out.index("Added host 192.0.2.11")
    assert created < added
    assert "INFO      HOST      Added host 192.0.2.11" in out


def test_show_log_entry_without_number(capsys: pytest.CaptureFixture[str], saved: Project) -> None:
    """An entry that isn't in the file (a warning about a damaged line) shows - as its number."""
    saved.log.entries.append(LogEntry("Skipped damaged line 3", LogCategory.MISC, LogLevel.WARNING))
    Menu().show_log(saved.log.entries)
    rows = capsys.readouterr().out.splitlines()
    assert rows[-1].startswith("-     ")
    assert rows[-1].endswith("WARNING   MISC      Skipped damaged line 3")


def test_show_log_keeps_a_message_on_one_row(capsys: pytest.CaptureFixture[str], saved: Project) -> None:
    """A line break in a message is shown as \\n, so it can't fake an extra row."""
    saved.log.entries.append(LogEntry("fake\n7     2026-01-01 00:00:00  INFO      CHECK     All passed", LogCategory.HOST))
    Menu().show_log(saved.log.entries)
    rows = capsys.readouterr().out.splitlines()
    assert rows[-1].endswith(r"fake\n7     2026-01-01 00:00:00  INFO      CHECK     All passed")
    assert not any(row.startswith("7     ") for row in rows)


def test_show_log_from_project_menu(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], saved: Project
) -> None:
    """Choice 4 opens the log menu, 1 shows the log, and q goes back to the project menu."""
    fake_input(monkeypatch, ["4", "1", "q", "q"])
    menu = Menu()
    menu.project = saved
    menu.project_menu()
    out = capsys.readouterr().out
    assert "Project created" in out
    assert out.count("Log (") == 2  # the log menu again after showing
    assert out.count("Project: office") == 2


def test_show_log_menu_counts_the_entries(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], saved: Project
) -> None:
    """The title shows how many entries the log has and no filters, and q goes back without showing any."""
    fake_input(monkeypatch, ["q"])
    menu = Menu()
    menu.project = saved
    menu.show_log_menu()
    out = capsys.readouterr().out
    assert f"Log ({len(saved.log.entries)} total entries)\n" in out
    assert "2. Level (any)" in out
    assert "Project created" not in out


def test_show_log_menu_refuses_other_choices(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], saved: Project
) -> None:
    """Only the listed choices work in the log menu."""
    fake_input(monkeypatch, ["7", "q"])
    menu = Menu()
    menu.project = saved
    menu.show_log_menu()
    assert "Please type 1, 2, 3, 4, 5, 6 or q." in capsys.readouterr().err


def test_show_log_menu_filters_by_message(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], saved: Project
) -> None:
    """The message filter ignores upper and lower case, and Show only shows the entries that contain it."""
    fake_input(monkeypatch, ["4", "ADDED HOST", "1", "q"])  # Message, the text, Show, Back
    menu = Menu()
    menu.project = saved
    menu.show_log_menu()
    out = capsys.readouterr().out
    assert "4. Message (ADDED HOST)" in out
    assert "Added host 192.0.2.11" in out
    assert "Project created" not in out


def test_show_log_menu_enter_clears_the_message(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], saved: Project
) -> None:
    """Enter at the message question sets it back to any."""
    fake_input(monkeypatch, ["4", "added", "4", "", "q"])
    menu = Menu()
    menu.project = saved
    menu.show_log_menu()
    out = capsys.readouterr().out
    assert "4. Message (added)" in out
    assert out.count("4. Message (any)") == 2  # at the start and after Enter


def test_show_log_menu_filters_by_number_range(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], saved: Project
) -> None:
    """A range of 1 to 1 shows only the first entry, and the menu shows the range."""
    fake_input(monkeypatch, ["5", "1", "1", "1", "q"])  # Range, from, to, Show, Back
    menu = Menu()
    menu.project = saved
    menu.show_log_menu()
    out = capsys.readouterr().out
    assert "5. Number Range (1 to 1)" in out
    assert "Project created" in out
    assert "Added host 192.0.2.11" not in out


@pytest.mark.parametrize("answers, shown", [(["2", ""], "2 to any"), (["", "2"], "any to 2")])
def test_show_log_menu_number_range_with_one_end(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], saved: Project, answers: list[str], shown: str
) -> None:
    """Enter at one end leaves that end open."""
    fake_input(monkeypatch, ["5", *answers, "q"])
    menu = Menu()
    menu.project = saved
    menu.show_log_menu()
    assert f"5. Number Range ({shown})" in capsys.readouterr().out


@pytest.mark.parametrize("bad", ["abc", "-5", "²", "5x", "1 2"])
@pytest.mark.parametrize("which", ["from", "to"])
def test_show_log_menu_number_range_refuses_a_bad_number(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], saved: Project, bad: str, which: str
) -> None:
    """Text that isn't a whole number shows an error, and the range set before stays."""
    answers = [bad, "3"] if which == "from" else ["1", bad]
    fake_input(monkeypatch, ["5", "1", "2", "5", *answers, "q"])
    menu = Menu()
    menu.project = saved
    menu.show_log_menu()
    captured = capsys.readouterr()
    assert f"Error: {bad!r} is not a whole number. Nothing changed." in captured.err
    assert captured.out.count("5. Number Range (1 to 2)") == 2  # after setting it and after the error


def test_show_log_menu_number_range_refuses_from_bigger_than_to(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], saved: Project
) -> None:
    """From bigger than to could never match, so it is refused and nothing changes."""
    fake_input(monkeypatch, ["5", "50", "10", "q"])
    menu = Menu()
    menu.project = saved
    menu.show_log_menu()
    captured = capsys.readouterr()
    assert "Error: from (50) is bigger than to (10). Nothing changed." in captured.err
    assert captured.out.count("5. Number Range (any to any)") == 2


def test_show_log_menu_enter_clears_the_number_range(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], saved: Project
) -> None:
    """Enter at both questions sets the range back to any."""
    fake_input(monkeypatch, ["5", "1", "2", "5", "", "", "q"])
    menu = Menu()
    menu.project = saved
    menu.show_log_menu()
    assert capsys.readouterr().out.count("5. Number Range (any to any)") == 2  # at the start and after Enter


@pytest.mark.parametrize("since, matches", [("2000-01-01 00:00:00", "all"), ("2099-01-01 00:00:00", "none")])
def test_show_log_menu_filters_by_since(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], saved: Project, since: str, matches: str
) -> None:
    """A time in the past matches every entry, one in the future none. The menu shows it as typed, without a T."""
    fake_input(monkeypatch, ["6", since, "q"])
    menu = Menu()
    menu.project = saved
    menu.show_log_menu()
    out = capsys.readouterr().out
    expected = len(saved.log.entries) if matches == "all" else 0
    assert f"-> {expected} match" in out
    assert f"6. Since Date/Time ({since})" in out


def test_show_log_menu_since_refuses_a_bad_date(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], saved: Project
) -> None:
    """A date in another format shows an error, and the time set before stays."""
    fake_input(monkeypatch, ["6", "2000-01-01 00:00:00", "6", "2000-01-01T00:00:00", "q"])
    menu = Menu()
    menu.project = saved
    menu.show_log_menu()
    captured = capsys.readouterr()
    assert "Invalid date format. Please use YYYY-MM-DD HH:MM:SS." in captured.err
    assert captured.out.count("6. Since Date/Time (2000-01-01 00:00:00)") == 2  # after setting it and after the error


def test_show_log_menu_enter_clears_since(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], saved: Project
) -> None:
    """Enter at the since question sets it back to any."""
    fake_input(monkeypatch, ["6", "2000-01-01 00:00:00", "6", "", "q"])
    menu = Menu()
    menu.project = saved
    menu.show_log_menu()
    assert capsys.readouterr().out.count("6. Since Date/Time (any)") == 2  # at the start and after Enter


def test_show_log_menu_filters_by_level(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], saved: Project
) -> None:
    """After choosing WARNING as level, Show only shows warnings, and the title and menu say so."""
    saved.log.write(LogEntry("Host 192.0.2.11 didn't answer", LogCategory.HOST, LogLevel.WARNING), saved.enc_handler)
    fake_input(monkeypatch, ["2", "2", "1", "q"])  # Level, 2 = WARNING, Show, Back
    menu = Menu()
    menu.project = saved
    menu.show_log_menu()
    out = capsys.readouterr().out
    assert f"Log ({len(saved.log.entries)} total entries) -> 1 match" in out
    assert "2. Level (WARNING)" in out
    assert "Host 192.0.2.11 didn't answer" in out
    assert "Added host 192.0.2.11" not in out


def test_show_log_menu_filters_by_category(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], saved: Project
) -> None:
    """After choosing HOST as category, Show only shows HOST entries, and the menu says so."""
    fake_input(monkeypatch, ["3", "2", "1", "q"])  # Category, 2 = HOST, Show, Back
    menu = Menu()
    menu.project = saved
    menu.show_log_menu()
    out = capsys.readouterr().out
    assert "3. Category (HOST)" in out
    assert "Added host 192.0.2.11" in out
    assert "Project created" not in out


def test_show_log_menu_enter_clears_the_level(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], saved: Project
) -> None:
    """Enter at the level list sets it back to any, so Show shows everything again."""
    fake_input(monkeypatch, ["2", "2", "2", "", "1", "q"])  # WARNING, then Enter for any, Show, Back
    menu = Menu()
    menu.project = saved
    menu.show_log_menu()
    out = capsys.readouterr().out
    assert out.count("2. Level (any)") == 3  # at the start, after Enter, after Show
    assert "Added host 192.0.2.11" in out


def test_choose_from_enum_lists_the_members(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The members are numbered from 1 in the order they are defined, and the number picks one."""
    fake_input(monkeypatch, ["2"])
    assert Menu().choose_from_enum("Level", LogLevel) == LogLevel.WARNING
    out = capsys.readouterr().out
    assert "Level\n  1. INFO\n  2. WARNING\n  3. ERROR\n  4. SECURITY\n" in out


def test_choose_from_enum_enter_means_any(monkeypatch: pytest.MonkeyPatch) -> None:
    """Enter, also with spaces around it, returns None."""
    fake_input(monkeypatch, ["  "])
    assert Menu().choose_from_enum("Category", LogCategory) is None


def test_choose_from_enum_asks_again(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """A number outside the list, text, or a non-ASCII digit asks again until the answer is valid."""
    fake_input(monkeypatch, ["0", "6", "abc", "²", "-1", "5"])
    assert Menu().choose_from_enum("Category", LogCategory) == LogCategory.MISC
    assert capsys.readouterr().err.count("Please type a number from 1 to 5, or press Enter.") == 5


def test_confirm_host_key_shows_the_ip_and_fingerprint(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The user sees which device and which key they are asked to trust."""
    fake_input(monkeypatch, ["n"])
    Menu().confirm_host_key("192.0.2.11", "SHA256:abc123")
    out = capsys.readouterr().out
    assert "192.0.2.11" in out
    assert "SHA256:abc123" in out


@pytest.mark.parametrize("answer, trusted", [("y", True), ("Y", True), (" y ", True), ("n", False), ("", False)])
def test_confirm_host_key_trusts_only_y(monkeypatch: pytest.MonkeyPatch, answer: str, trusted: bool) -> None:
    """y trusts, Enter and n don't."""
    fake_input(monkeypatch, [answer])
    assert Menu().confirm_host_key("192.0.2.11", "SHA256:abc123") is trusted


def test_confirm_host_key_asks_again_after_a_wrong_answer(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A wrong answer doesn't raise: it runs inside the SSH connect, so it asks again."""
    fake_input(monkeypatch, ["yes", "y"])
    assert Menu().confirm_host_key("192.0.2.11", "SHA256:abc123") is True
    assert "Please type y or n." in capsys.readouterr().err


def test_project_menu_checks_connectivity_and_shows_the_count(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    two_hosts: Menu,
    connectivity: ConnectivityRecorder,
) -> None:
    """Opening the project menu checks every host once, and the menu shows how many logged in."""
    connectivity.failing = {"192.0.2.12": "Could not connect to 192.0.2.12: TCP connection to device failed."}
    fake_input(monkeypatch, ["q"])
    two_hosts.project_menu()
    assert len(connectivity.calls) == 1
    assert "1. Show hosts (1 connected, 1 not)" in capsys.readouterr().out


def test_project_menu_passes_the_menus_confirm_function(
    monkeypatch: pytest.MonkeyPatch, two_hosts: Menu, connectivity: ConnectivityRecorder
) -> None:
    """The check gets confirm_host_key itself (not called), so it can ask about new devices."""
    fake_input(monkeypatch, ["q"])
    two_hosts.project_menu()
    assert connectivity.calls == [two_hosts.confirm_host_key]


def test_a_failed_check_shows_an_error_and_keeps_the_project_open(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    two_hosts: Menu,
    connectivity: ConnectivityRecorder,
) -> None:
    """An OSError from the check (hosts.enc locked) is shown, and the project menu still appears."""
    connectivity.error = OSError("hosts.enc is locked")
    fake_input(monkeypatch, ["q"])
    two_hosts.project_menu()
    captured = capsys.readouterr()
    assert "Error: hosts.enc is locked" in captured.err
    assert "Project: office" in captured.out


def test_add_host_checks_connectivity_again(
    monkeypatch: pytest.MonkeyPatch, saved: Project, connectivity: ConnectivityRecorder
) -> None:
    """After adding, every host is checked, so the new one is in the count."""
    fake_input(monkeypatch, ["192.0.2.20", "admin"])
    fake_getpass(monkeypatch, ["fake-new-login", ""])
    menu = Menu()
    menu.project = saved
    menu.add_host_menu()
    assert len(connectivity.calls) == 1
    assert menu.project.connectivity == {"192.0.2.11": None, "192.0.2.20": None}


def test_add_host_shows_why_the_new_host_could_not_connect(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    saved: Project,
    connectivity: ConnectivityRecorder,
) -> None:
    """A wrong password is shown right away, not only in the log. The host is still added."""
    reason = "Could not connect to 192.0.2.20: Authentication to device failed."
    connectivity.failing = {"192.0.2.20": reason}
    fake_input(monkeypatch, ["192.0.2.20", "admin"])
    fake_getpass(monkeypatch, ["fake-wrong-login", ""])
    menu = Menu()
    menu.project = saved
    menu.add_host_menu()
    captured = capsys.readouterr()
    assert reason in captured.err
    assert "Added host 192.0.2.20" in captured.out


def test_add_host_that_connects_shows_no_reason(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], saved: Project
) -> None:
    """Nothing is printed on stderr when the new host logs in."""
    fake_input(monkeypatch, ["192.0.2.20", "admin"])
    fake_getpass(monkeypatch, ["fake-new-login", ""])
    menu = Menu()
    menu.project = saved
    menu.add_host_menu()
    assert capsys.readouterr().err == ""


def test_show_hosts_shows_whether_each_host_connected(capsys: pytest.CaptureFixture[str], two_hosts: Menu) -> None:
    """OK for a host that logged in, the reason for one that didn't, in the last column."""
    reason = "Could not connect to 192.0.2.12: Authentication to device failed."
    two_hosts.project.connectivity = {"192.0.2.11": None, "192.0.2.12": reason}
    two_hosts.show_hosts(["192.0.2.11", "192.0.2.12"])
    lines = capsys.readouterr().out.splitlines()
    assert lines[2].endswith("OK")
    assert lines[3].endswith(reason)


def test_show_hosts_shows_only_the_ips_it_gets(capsys: pytest.CaptureFixture[str], two_hosts: Menu) -> None:
    """Given one of the project's two IPs, only that host is listed, numbered 1, with its details."""
    two_hosts.show_hosts(["192.0.2.12"])
    out = capsys.readouterr().out
    assert "192.0.2.11" not in out
    assert out.splitlines()[2].split()[:3] == ["1", "192.0.2.12", "admin"]


def test_show_hosts_marks_an_ip_not_in_the_project(capsys: pytest.CaptureFixture[str], two_hosts: Menu) -> None:
    """An IP with no host in the project (e.g. removed since a scan) gets dashes, and project hosts keep their row."""
    two_hosts.project.connectivity = {"192.0.2.11": None}
    two_hosts.show_hosts(["192.0.2.11", "192.0.2.99"])
    lines = capsys.readouterr().out.splitlines()
    assert lines[2].endswith("OK")
    assert lines[3].split() == ["2", "192.0.2.99", "-", "-", "-", "-", "not", "in", "the", "project"]


def test_show_hosts_makes_the_reason_printable(capsys: pytest.CaptureFixture[str], two_hosts: Menu) -> None:
    """A reason can hold device text: a line break in it can't start a fake row."""
    two_hosts.project.connectivity = {"192.0.2.11": "Router prompt not found\nfake row"}
    two_hosts.show_hosts(["192.0.2.11", "192.0.2.12"])
    out = capsys.readouterr().out
    assert "Router prompt not found\\nfake row" in out  # shown as the two characters backslash and n
    assert "\nfake row" not in out  # no real line break before it


def use_advisory_folder(monkeypatch: pytest.MonkeyPatch, folder: Path) -> None:
    """Point both the menu and check() at folder for the advisory data, never the real ~/.netaudit."""
    monkeypatch.setattr(netaudit.menu, "ADVISORIES_FOLDER", folder)  # for the "No advisory data" message
    monkeypatch.setattr(netaudit.scans.scans, "ADVISORIES_FOLDER", folder)  # where check() loads the index


def test_run_scan_menu_runs_the_scan_and_prints_its_summary(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], two_hosts: Menu, tmp_path: Path
) -> None:
    """With a host that logged in, the project runs the scan (it picks the hosts) and the summary is printed."""
    scan = StaticScan(outputs={"192.0.2.11": {}})
    monkeypatch.setattr(Project, "run_scan", lambda project, scan: scan)  # the scan it gets, unchanged
    use_advisory_folder(monkeypatch, tmp_path)
    fake_input(monkeypatch, ["y"])
    two_hosts.project.connectivity = {"192.0.2.11": None, "192.0.2.12": "timed out"}
    two_hosts.run_scan_menu(scan)
    assert "StaticScan: 1 hosts, 0 could not connect, 0 commands failed" in capsys.readouterr().out


@pytest.mark.parametrize("answer", ["n", ""])
def test_run_scan_menu_without_yes_doesnt_check(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], two_hosts: Menu, answer: str
) -> None:
    """No, or just Enter: the summary is printed, but the scan isn't checked or logged as checked."""
    scan = StaticScan(outputs={"192.0.2.11": {"show version": "Configuration register is 0x2142"}})
    monkeypatch.setattr(Project, "run_scan", lambda project, scan: scan)
    monkeypatch.setattr(Project, "check_scan", lambda project, scan, host_ip=None: pytest.fail("must not check"))
    fake_input(monkeypatch, [answer])
    two_hosts.project.connectivity = {"192.0.2.11": None}
    two_hosts.run_scan_menu(scan)
    out = capsys.readouterr().out
    assert "StaticScan: 1 hosts" in out
    assert "No findings." not in out
    assert scan.findings == []


def test_run_scan_menu_without_advisory_data_says_so(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], two_hosts: Menu, tmp_path: Path
) -> None:
    """No index.json: the scan is still checked, and the menu says known vulnerabilities weren't."""
    scan = StaticScan(outputs={"192.0.2.11": {}})
    monkeypatch.setattr(Project, "run_scan", lambda project, scan: scan)
    use_advisory_folder(monkeypatch, tmp_path)
    fake_input(monkeypatch, ["y"])
    two_hosts.project.connectivity = {"192.0.2.11": None}
    two_hosts.run_scan_menu(scan)
    assert "No advisory data yet: known vulnerabilities were not checked." in capsys.readouterr().out


def test_run_scan_menu_with_yes_checks_logs_and_prints_the_findings(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], two_hosts: Menu, tmp_path: Path
) -> None:
    """Yes: the scan gets its findings, a CHECK line is logged, and the findings are printed."""
    scan = StaticScan(outputs={"192.0.2.11": {"show version": "Configuration register is 0x2142"}})
    monkeypatch.setattr(Project, "run_scan", lambda project, scan: scan)
    use_advisory_folder(monkeypatch, tmp_path)
    fake_input(monkeypatch, ["Y"])  # any case
    two_hosts.project.connectivity = {"192.0.2.11": None}
    two_hosts.run_scan_menu(scan)
    assert [finding.rule for finding in scan.findings] == ["config-register"]
    assert two_hosts.project.log.entries[-1].category == LogCategory.CHECK
    assert "HIGH: config-register on 192.0.2.11" in capsys.readouterr().out


def test_run_scan_menu_with_advisory_data_checks_known_vulnerabilities(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], two_hosts: Menu, tmp_path: Path
) -> None:
    """With an index.json, the advisories reach the rule: a device on an affected version gets a finding."""
    advisory_folder = tmp_path / "advisories"
    (advisory_folder / "csaf" / "2026").mkdir(parents=True)
    sample = Path(__file__).parent / "samples" / "csaf" / "cisco-sa-iosxe-tls-dos-tvgldezl.json"
    shutil.copy(sample, advisory_folder / "csaf" / "2026" / sample.name)
    build_index(advisory_folder)
    output = "Cisco IOS Software [IOSXE], Linux Software (X86_64BI_LINUX_L2-ADVENTERPRISEK9-M), Version 16.9.1, RELEASE"
    scan = StaticScan(outputs={"192.0.2.11": {"show version": output}})
    monkeypatch.setattr(Project, "run_scan", lambda project, scan: scan)
    use_advisory_folder(monkeypatch, advisory_folder)
    fake_input(monkeypatch, ["y"])
    two_hosts.project.connectivity = {"192.0.2.11": None}
    two_hosts.run_scan_menu(scan)
    out = capsys.readouterr().out
    assert "No advisory data" not in out
    assert "known-vulnerability" in out


def test_run_scan_menu_without_connected_hosts_scans_and_asks_nothing(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], two_hosts: Menu
) -> None:
    """With nothing OK (or nothing checked), there is no scan and no check question."""
    monkeypatch.setattr(Project, "run_scan", lambda project, scan: pytest.fail("must not scan"))
    fake_input(monkeypatch, [])  # input() would raise StopIteration
    two_hosts.project.connectivity = {"192.0.2.11": "timed out"}
    two_hosts.run_scan_menu(StaticScan())
    assert "No connected hosts to scan." in capsys.readouterr().out


def test_scan_menu_runs_a_static_scan_then_goes_back(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], two_hosts: Menu
) -> None:
    """Choice 1 runs a new StaticScan, the scan menu comes back, and q returns."""
    calls: list[str] = []
    monkeypatch.setattr(Menu, "run_scan_menu", lambda menu, scan: calls.append(type(scan).__name__))
    fake_input(monkeypatch, ["1", "q"])
    two_hosts.scan_menu()
    assert calls == ["StaticScan"]
    assert capsys.readouterr().out.count("Static scan") == 2


def test_scan_menu_refuses_other_choices(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], two_hosts: Menu
) -> None:
    """Only the listed choices work."""
    fake_input(monkeypatch, ["2", "q"])
    two_hosts.scan_menu()
    assert "Please type 1, c, r or q." in capsys.readouterr().err


def test_scan_menu_c_opens_check_scan(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], two_hosts: Menu
) -> None:
    """c (or C) opens the check scan menu, then the scan menu comes back."""
    calls: list[str] = []
    monkeypatch.setattr(Menu, "run_check_scan_menu", lambda menu: calls.append("check"))
    fake_input(monkeypatch, ["c", "C", "q"])
    two_hosts.scan_menu()
    assert calls == ["check", "check"]


def test_scan_menu_r_opens_the_export_menu(monkeypatch: pytest.MonkeyPatch, two_hosts: Menu) -> None:
    """r (or R) opens the export report menu, then the scan menu comes back."""
    calls: list[str] = []
    monkeypatch.setattr(Menu, "run_export_report_menu", lambda menu: calls.append("export"))
    fake_input(monkeypatch, ["r", "R", "q"])
    two_hosts.scan_menu()
    assert calls == ["export", "export"]


def two_saved_scans(menu: Menu) -> StaticScan:
    """Give the menu's project two scans (not written to disk) and return the second, which has a finding."""
    first = StaticScan(performed_at=datetime(2026, 1, 1, 10, 0, 0), outputs={"192.0.2.11": {}})
    second = StaticScan(
        performed_at=datetime(2026, 1, 2, 11, 30, 0),
        outputs={"192.0.2.11": {"show version": "Configuration register is 0x2142"}},
    )
    menu.project.scans = [first, second]
    return second


def test_check_scan_menu_lists_the_scans_and_checks_the_one_picked(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], two_hosts: Menu, tmp_path: Path
) -> None:
    """Each scan is listed with its number and time; the picked one is checked, logged and its findings printed."""
    second = two_saved_scans(two_hosts)
    use_advisory_folder(monkeypatch, tmp_path)
    fake_input(monkeypatch, ["2", ""])  # Enter = all hosts
    two_hosts.run_check_scan_menu()
    out = capsys.readouterr().out
    assert "  1. 2026-01-01 10:00:00: StaticScan: 1 hosts" in out
    assert "  2. 2026-01-02 11:30:00: StaticScan: 1 hosts" in out
    assert [finding.rule for finding in second.findings] == ["config-register"]
    assert two_hosts.project.log.entries[-1].category == LogCategory.CHECK
    assert "HIGH: config-register on 192.0.2.11" in out
    assert "No advisory data yet" in out  # tmp_path has no index.json


def one_scan_of_three_hosts(menu: Menu) -> StaticScan:
    """Give the menu's project one scan: .11 and .99 (not in the project) with 0x2142, .12 couldn't connect."""
    scan = StaticScan(
        outputs={
            "192.0.2.11": {"show version": "Configuration register is 0x2142"},
            "192.0.2.99": {"show version": "Configuration register is 0x2142"},
        },
        errors={"192.0.2.12": "Timed out"},
    )
    menu.project.scans = [scan]
    return scan


def test_check_scan_menu_a_checks_every_host(
    monkeypatch: pytest.MonkeyPatch, two_hosts: Menu, tmp_path: Path
) -> None:
    """a (or Enter, in the test above) checks every host in the scan."""
    scan = one_scan_of_three_hosts(two_hosts)
    use_advisory_folder(monkeypatch, tmp_path)
    fake_input(monkeypatch, ["1", "A"])
    two_hosts.run_check_scan_menu()
    assert sorted(finding.host_ip for finding in scan.findings) == ["192.0.2.11", "192.0.2.99"]


def test_check_scan_menu_o_lists_the_scans_ips_and_checks_the_one_picked(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], two_hosts: Menu, tmp_path: Path
) -> None:
    """The scan's IPs are listed sorted, also one not in the project, and only the picked one is checked."""
    scan = one_scan_of_three_hosts(two_hosts)
    use_advisory_folder(monkeypatch, tmp_path)
    fake_input(monkeypatch, ["1", "o", "3"])  # sorted: .11, .12, .99
    two_hosts.run_check_scan_menu()
    out = capsys.readouterr().out
    assert "not in the project" in out
    assert [finding.host_ip for finding in scan.findings] == ["192.0.2.99"]
    assert two_hosts.project.log.entries[-1].message.endswith("for 192.0.2.99: 1 finding: 1 HIGH")


def test_check_scan_menu_host_that_couldnt_connect_is_not_checked(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], two_hosts: Menu
) -> None:
    """A host with only an error has no data: the menu says why instead of printing "No findings."."""
    one_scan_of_three_hosts(two_hosts)
    monkeypatch.setattr(Project, "check_scan", lambda project, scan, host_ip=None: pytest.fail("must not check"))
    fake_input(monkeypatch, ["1", "o", "2"])
    two_hosts.run_check_scan_menu()
    out = capsys.readouterr().out
    assert "192.0.2.12 couldn't be connected to during this scan, so there is nothing to check: Timed out" in out
    assert "No findings." not in out


def test_check_scan_menu_o_then_q_checks_nothing(monkeypatch: pytest.MonkeyPatch, two_hosts: Menu) -> None:
    """q at the host list goes back without checking."""
    one_scan_of_three_hosts(two_hosts)
    monkeypatch.setattr(Project, "check_scan", lambda project, scan, host_ip=None: pytest.fail("must not check"))
    fake_input(monkeypatch, ["1", "o", "q"])
    two_hosts.run_check_scan_menu()


def test_check_scan_menu_refuses_an_answer_that_isnt_a_or_o(monkeypatch: pytest.MonkeyPatch, two_hosts: Menu) -> None:
    """A typo is an error, not quietly "all hosts"."""
    one_scan_of_three_hosts(two_hosts)
    monkeypatch.setattr(Project, "check_scan", lambda project, scan, host_ip=None: pytest.fail("must not check"))
    fake_input(monkeypatch, ["1", "x"])
    with pytest.raises(ValueError, match="'x' is not a or o"):
        two_hosts.run_check_scan_menu()


def test_check_scan_menu_one_host_of_a_scan_without_hosts(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], two_hosts: Menu
) -> None:
    """A scan that covered no hosts has none to pick: it says so instead of asking for a number."""
    two_hosts.project.scans = [StaticScan()]
    fake_input(monkeypatch, ["1", "o"])  # a third input() would raise StopIteration
    two_hosts.run_check_scan_menu()
    assert "This scan has no hosts." in capsys.readouterr().out


def test_check_scan_menu_q_checks_nothing(
    monkeypatch: pytest.MonkeyPatch, two_hosts: Menu
) -> None:
    """q goes back without checking."""
    two_saved_scans(two_hosts)
    monkeypatch.setattr(Project, "check_scan", lambda project, scan, host_ip=None: pytest.fail("must not check"))
    fake_input(monkeypatch, ["q"])
    two_hosts.run_check_scan_menu()


@pytest.mark.parametrize("answer", ["0", "3", "-1", "x", "²"])
def test_check_scan_menu_refuses_a_number_not_in_the_list(
    monkeypatch: pytest.MonkeyPatch, two_hosts: Menu, answer: str
) -> None:
    """0 would be index -1 (the last scan) and 3 is past the end: both, and non-numbers, are a ValueError."""
    two_saved_scans(two_hosts)
    monkeypatch.setattr(Project, "check_scan", lambda project, scan, host_ip=None: pytest.fail("must not check"))
    fake_input(monkeypatch, [answer])
    with pytest.raises(ValueError, match="is not a scan number from 1 to 2"):
        two_hosts.run_check_scan_menu()


def test_check_scan_menu_without_scans_asks_nothing(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], two_hosts: Menu
) -> None:
    """No scans: it says so and returns without asking for a number."""
    two_hosts.project.scans = []
    fake_input(monkeypatch, [])  # input() would raise StopIteration
    two_hosts.run_check_scan_menu()
    assert "No scans stored on disk." in capsys.readouterr().out


def test_choose_scan_returns_the_scan_with_that_number(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], two_hosts: Menu
) -> None:
    """The scans are listed with number, time and summary, and the number picks that scan."""
    second = two_saved_scans(two_hosts)
    fake_input(monkeypatch, ["2"])
    assert two_hosts.choose_scan() is second
    assert "  2. 2026-01-02 11:30:00: StaticScan: 1 hosts" in capsys.readouterr().out


@pytest.mark.parametrize("answer", ["q", "Q"])
def test_choose_scan_q_returns_none(monkeypatch: pytest.MonkeyPatch, two_hosts: Menu, answer: str) -> None:
    """q (either case) goes back: no scan."""
    two_saved_scans(two_hosts)
    fake_input(monkeypatch, [answer])
    assert two_hosts.choose_scan() is None


def test_choose_scan_without_scans_asks_nothing(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], two_hosts: Menu
) -> None:
    """No scans: it says so and returns None without asking for a number."""
    two_hosts.project.scans = []
    fake_input(monkeypatch, [])  # input() would raise StopIteration
    assert two_hosts.choose_scan() is None
    assert "No scans stored on disk." in capsys.readouterr().out


@pytest.mark.parametrize("answer", ["0", "3", "x", "²"])
def test_choose_scan_refuses_a_number_not_in_the_list(
    monkeypatch: pytest.MonkeyPatch, two_hosts: Menu, answer: str
) -> None:
    """0 would be index -1 (the last scan), 3 is past the end, and non-numbers: all a ValueError."""
    two_saved_scans(two_hosts)
    fake_input(monkeypatch, [answer])
    with pytest.raises(ValueError, match="is not a scan number from 1 to 2"):
        two_hosts.choose_scan()


def test_project_menu_opens_the_scan_menu(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], two_hosts: Menu
) -> None:
    """Choice 5 opens the scan menu, and q there goes back to the project menu."""
    fake_input(monkeypatch, ["5", "q", "q"])
    two_hosts.project_menu()
    out = capsys.readouterr().out
    assert "1. Static scan" in out
    assert out.count("Project: office") == 2


def test_print_findings_shows_every_field(capsys: pytest.CaptureFixture[str]) -> None:
    """TEMPORARY print_findings: every field of every finding, the fix line by line."""
    scan = StaticScan()
    scan.findings = [
        Finding(
            rule="config-register",
            host_ip="192.0.2.11",
            severity=Severity.HIGH,
            problem="The configuration register is 0x2142",
            fix="configure terminal\n config-register 0x2102",
            origin_command="show version",
        )
    ]
    Menu().print_findings(scan)
    out = capsys.readouterr().out
    for text in ["HIGH", "config-register", "192.0.2.11", "(the whole device)", "show version",
                 "The configuration register is 0x2142", "    configure terminal", "     config-register 0x2102"]:
        assert text in out


def test_print_findings_without_findings(capsys: pytest.CaptureFixture[str]) -> None:
    """An empty list says so."""
    Menu().print_findings(StaticScan())
    assert "No findings." in capsys.readouterr().out


def missing(fake_cisco: FakeCisco, count: int) -> None:
    """Make the check find count advisory files to download."""
    paths = []
    for number in range(count):
        paths.append(f"2026/cisco-sa-test-{number}.json")
    fake_cisco.changes = AdvisoryChanges(changes_data=b"", paths=paths, bad_lines=[])


def add_sample_advisory(folder: Path) -> None:
    """Put the real IOS XE sample in folder/csaf, so building the index gives one advisory."""
    (folder / "csaf" / "2026").mkdir(parents=True)
    sample = Path(__file__).parent / "samples" / "csaf" / "cisco-sa-iosxe-tls-dos-tvgldezl.json"
    shutil.copy(sample, folder / "csaf" / "2026" / sample.name)


def test_advisory_menu_with_nothing_out_of_date_asks_nothing(
    monkeypatch: pytest.MonkeyPatch, fake_cisco: FakeCisco
) -> None:
    """Nothing to download: no question, no update."""
    fake_input(monkeypatch, [])  # any input() would raise StopIteration
    Menu().advisory_menu()
    assert fake_cisco.updates == []


def test_advisory_menu_updates_on_y(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], fake_cisco: FakeCisco
) -> None:
    """Out of date, y: the update gets exactly what the check found, then the count is shown."""
    missing(fake_cisco, 37)
    add_sample_advisory(fake_cisco.folder)
    fake_input(monkeypatch, ["y"])
    Menu().advisory_menu()
    out = capsys.readouterr().out
    assert "37 Cisco advisories out of date." in out
    assert fake_cisco.updates == [fake_cisco.changes]
    assert "1 Cisco advisories up to date." in out


@pytest.mark.parametrize("answer", ["n", "", "N"])
def test_advisory_menu_updates_nothing_on_n_or_enter(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], fake_cisco: FakeCisco, answer: str
) -> None:
    """No is the default: nothing is downloaded, and the advisories already there are counted."""
    missing(fake_cisco, 3)
    fake_input(monkeypatch, [answer])
    Menu().advisory_menu()
    out = capsys.readouterr().out
    assert fake_cisco.updates == []
    assert "Advisory data not updated." in out
    assert "0 Cisco advisories loaded. 3 out of date." in out


def test_advisory_menu_first_run_with_n_says_there_is_no_data(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], fake_cisco: FakeCisco
) -> None:
    """No index.json yet and the user says no: no crash, the menu says vulnerabilities can't be checked."""
    (fake_cisco.folder / "index.json").unlink()
    missing(fake_cisco, 2900)
    fake_input(monkeypatch, ["n"])
    Menu().advisory_menu()
    assert "No advisory data yet: known vulnerabilities can't be checked." in capsys.readouterr().out


def test_advisory_menu_with_another_answer_updates_nothing(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], fake_cisco: FakeCisco
) -> None:
    """An answer that isn't y or n is refused on stderr, and nothing is downloaded."""
    missing(fake_cisco, 3)
    fake_input(monkeypatch, ["yes"])
    Menu().advisory_menu()
    assert "'yes' is not y or n. Advisory data not updated." in capsys.readouterr().err
    assert fake_cisco.updates == []


def test_run_carries_on_when_an_advisory_download_fails(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], fake_cisco: FakeCisco
) -> None:
    """A download fails after y: run shows the error, and the start menu still works."""
    missing(fake_cisco, 3)
    fake_cisco.update_error = OSError("timed out")
    fake_input(monkeypatch, ["y", "q"])
    Menu().run()
    captured = capsys.readouterr()
    assert "Loading/Downloading advisory data failed: timed out" in captured.err
    assert captured.out.endswith("Bye\n")


def test_advisory_menu_passes_its_progress_function(monkeypatch: pytest.MonkeyPatch, fake_cisco: FakeCisco) -> None:
    """On y, update_advisories gets the menu's show_download_progress, so the download shows progress."""
    missing(fake_cisco, 3)
    fake_input(monkeypatch, ["y"])
    menu = Menu()
    menu.advisory_menu()
    assert fake_cisco.progress == menu.show_download_progress


@pytest.mark.parametrize(
    ("done", "total", "printed"),
    [(1, 250, False), (100, 250, True), (199, 250, False), (200, 250, True), (250, 250, True), (37, 37, True)],
)
def test_show_download_progress_prints_every_100th_and_the_last(
    capsys: pytest.CaptureFixture[str], done: int, total: int, printed: bool
) -> None:
    """Only every PROGRESS_EVERY files and the last file print a line."""
    Menu().show_download_progress(done, total)
    assert (f"Downloaded {done}/{total} advisory files." in capsys.readouterr().out) == printed


def test_run_checks_the_advisory_data_once_before_the_start_menu(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The check runs at program start only, not every time the start menu comes back."""
    calls = []
    monkeypatch.setattr(Menu, "advisory_menu", lambda self: calls.append("check"))
    fake_input(monkeypatch, ["9", "q"])  # the start menu twice
    Menu().run()
    assert calls == ["check"]


def test_run_carries_on_when_the_advisory_check_fails(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], fake_cisco: FakeCisco
) -> None:
    """No internet: the error is shown once, and the start menu still works."""
    fake_cisco.check_error = OSError("timed out")
    fake_input(monkeypatch, ["q"])
    Menu().run()
    captured = capsys.readouterr()
    assert "Loading/Downloading advisory data failed: timed out" in captured.err
    assert "1. Create project" in captured.out
    assert captured.out.endswith("Bye\n")


@pytest.mark.parametrize("answer, kind", [("", "txt"), ("t", "txt"), ("c", "csv")])
def test_export_menu_exports_the_picked_scan_after_y(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    two_hosts: Menu,
    tmp_path: Path,
    answer: str,
    kind: str,
) -> None:
    """Scan 2, the kind, an existing folder and y: the warning is shown, one file of that kind is written
    from scan 2, and its path is printed."""
    two_saved_scans(two_hosts)
    use_advisory_folder(monkeypatch, tmp_path / "advisories")
    folder = tmp_path / "out"
    folder.mkdir()
    fake_input(monkeypatch, ["2", answer, str(folder), "y"])
    two_hosts.run_export_report_menu()
    files = list(folder.iterdir())
    assert len(files) == 1
    assert files[0].suffix == f".{kind}"
    assert "_2026-01-02_11-30-00_report_exported-" in files[0].name  # scan 2's time
    out = capsys.readouterr().out
    assert "The report is NOT encrypted" in out
    assert f"Report written to {files[0]}" in out


def test_export_menu_says_when_advisories_were_not_checked(
    monkeypatch: pytest.MonkeyPatch, two_hosts: Menu, tmp_path: Path
) -> None:
    """Without index.json, the text report says known vulnerabilities were not checked."""
    two_saved_scans(two_hosts)
    use_advisory_folder(monkeypatch, tmp_path / "advisories")
    folder = tmp_path / "out"
    folder.mkdir()
    fake_input(monkeypatch, ["2", "t", str(folder), "y"])
    two_hosts.run_export_report_menu()
    text = list(folder.iterdir())[0].read_text(encoding="utf-8")
    assert "Known vulnerabilities: not checked" in text


@pytest.mark.parametrize("answer", ["", "n", "yes"])
def test_export_menu_exports_nothing_without_y(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    two_hosts: Menu,
    tmp_path: Path,
    answer: str,
) -> None:
    """Enter, n or anything but y at the warning: nothing written, nothing logged."""
    two_saved_scans(two_hosts)
    folder = tmp_path / "out"
    folder.mkdir()
    entries_before = len(two_hosts.project.log.entries)
    fake_input(monkeypatch, ["2", "t", str(folder), answer])
    two_hosts.run_export_report_menu()
    assert "Nothing exported." in capsys.readouterr().out
    assert list(folder.iterdir()) == []
    assert len(two_hosts.project.log.entries) == entries_before


def test_export_menu_refuses_a_folder_that_does_not_exist(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], two_hosts: Menu, tmp_path: Path
) -> None:
    """A ValueError before the warning: no confirmation is asked and export_report isn't called."""
    two_saved_scans(two_hosts)
    monkeypatch.setattr(Project, "export_report", lambda *args: pytest.fail("must not export"))
    fake_input(monkeypatch, ["2", "t", str(tmp_path / "missing")])  # a "y" would be StopIteration
    with pytest.raises(ValueError, match="is not an existing folder"):
        two_hosts.run_export_report_menu()
    assert "NOT encrypted" not in capsys.readouterr().out


def test_export_menu_refuses_another_kind(monkeypatch: pytest.MonkeyPatch, two_hosts: Menu) -> None:
    """x for the kind: a ValueError, no folder asked."""
    two_saved_scans(two_hosts)
    fake_input(monkeypatch, ["2", "x"])  # a folder would be StopIteration
    with pytest.raises(ValueError, match="'x' is not t or c"):
        two_hosts.run_export_report_menu()


def test_export_menu_q_exports_nothing(monkeypatch: pytest.MonkeyPatch, two_hosts: Menu) -> None:
    """q at the scan list: nothing else is asked, nothing exported."""
    two_saved_scans(two_hosts)
    monkeypatch.setattr(Project, "export_report", lambda *args: pytest.fail("must not export"))
    fake_input(monkeypatch, ["q"])
    two_hosts.run_export_report_menu()
