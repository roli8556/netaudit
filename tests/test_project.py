"""Tests for netaudit/project.py."""

import base64
import json
import time
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

import paramiko
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from netmiko.exceptions import ReadTimeout

import netaudit.scans.scans
from conftest import PROJECT_PASSWORD
from netaudit import connection as connection_module
from netaudit import project as project_module
from netaudit.enc_handler import EncHandler
from netaudit.host import Host
from netaudit.log import LogCategory, LogLevel, ProjectLog
from netaudit.project import SALT_FILE, Project, ProjectConfig, ProjectIssue
from netaudit.scans.scans import (
    COMMAND_FAILED,
    SCAN_TYPES,
    STATIC_SCAN_TOPICS,
    Scan,
    StaticScan,
)


# Every test in this file creates projects with tiny Argon2 settings (see conftest.py).
pytestmark = pytest.mark.usefixtures("fast_argon2")


def write_encrypted(path: Path, text: str, enc_handler: EncHandler) -> None:
    """Write text to path encrypted, as netaudit does, to test what load does with its content."""
    path.write_bytes(enc_handler.encrypt(text.encode("utf-8")))


def read_decrypted(path: Path, enc_handler: EncHandler) -> str:
    """Return the decrypted text of a file netaudit wrote."""
    return enc_handler.decrypt(path.read_bytes()).decode("utf-8")


def test_config_has_default_settings() -> None:
    """A config only needs a name, the settings have defaults."""
    config = ProjectConfig("office")
    assert config.name == "office"
    assert config.ssh_port == 22
    assert config.ssh_timeout == 10
    assert config.accept_unknown_host_keys is False  # trusting unknown devices must be chosen


@pytest.mark.parametrize("value", ["yes", "True", 1, 0, None])
def test_accept_unknown_host_keys_must_be_a_bool(value: object) -> None:
    """Only True and False: anything else, as from a damaged config.enc, is refused."""
    with pytest.raises(ValueError, match="Accept unknown host keys"):
        ProjectConfig("office", accept_unknown_host_keys=value)  # type: ignore[arg-type]


def test_accept_unknown_host_keys_survives_save_and_load(tmp_path: Path, enc_handler: EncHandler) -> None:
    """True is saved in config.enc and loaded back as True."""
    ProjectConfig("office", accept_unknown_host_keys=True).save(tmp_path / "config.enc", enc_handler)
    assert ProjectConfig.load(tmp_path / "config.enc", enc_handler).accept_unknown_host_keys is True


def test_each_config_gets_its_own_created_time() -> None:
    """The time is taken when a config is created, not when the module is imported."""
    first = ProjectConfig("first")
    time.sleep(1.1)  # the timestamp has a resolution of one second
    second = ProjectConfig("second")
    assert first.created_time != second.created_time


def test_project_stores_path_and_config(enc_handler: EncHandler) -> None:
    """A project keeps the folder and config it was given."""
    config = ProjectConfig("office")
    project = Project(Path("office"), config, enc_handler)
    assert project.path == Path("office")
    assert project.config == config
    assert project.enc_handler is enc_handler


def test_different_projects_are_not_equal(enc_handler: EncHandler) -> None:
    """Projects are compared by their contents."""
    bank = Project(Path("bank"), ProjectConfig("bank"), enc_handler)
    school = Project(Path("school"), ProjectConfig("school"), enc_handler)
    assert bank != school


def test_projects_do_not_share_hosts(enc_handler: EncHandler) -> None:
    """A host added to one project doesn't appear in another."""
    bank = Project(Path("bank"), ProjectConfig("bank"), enc_handler)
    school = Project(Path("school"), ProjectConfig("school"), enc_handler)
    host = Host("192.0.2.11", "auditor", "fake-login")
    bank.hosts.append(host)
    assert bank.hosts == [host]
    assert school.hosts == []


def test_projects_do_not_share_scans(enc_handler: EncHandler) -> None:
    """A scan added to one project doesn't appear in another."""
    bank = Project(Path("bank"), ProjectConfig("bank"), enc_handler)
    school = Project(Path("school"), ProjectConfig("school"), enc_handler)
    scan = Scan()
    bank.scans.append(scan)
    assert bank.scans == [scan]
    assert school.scans == []


def test_printing_a_project_hides_host_passwords(enc_handler: EncHandler) -> None:
    """Printing a whole project doesn't leak the passwords inside it."""
    project = Project(Path("office"), ProjectConfig("office"), enc_handler)
    project.hosts.append(Host("192.0.2.11", "auditor", "fake-login", enable_password="fake-enable"))
    assert "fake-login" not in repr(project)
    assert "fake-enable" not in repr(project)


def test_save_writes_the_config_as_json(tmp_path: Path, enc_handler: EncHandler) -> None:
    """A saved config contains all its fields, and none of them can be read without the key."""
    config = ProjectConfig("Västerås")
    path = tmp_path / "config.enc"
    config.save(path, enc_handler)
    assert json.loads(read_decrypted(path, enc_handler)) == asdict(config)
    assert "Västerås".encode("utf-8") not in path.read_bytes()


def test_save_replaces_an_existing_file(tmp_path: Path, enc_handler: EncHandler) -> None:
    """Saving again overwrites the old config and leaves no temporary file."""
    path = tmp_path / "config.enc"
    ProjectConfig("old").save(path, enc_handler)
    ProjectConfig("new").save(path, enc_handler)
    assert json.loads(read_decrypted(path, enc_handler))["name"] == "new"
    assert list(tmp_path.iterdir()) == [path]


def test_failed_save_keeps_the_old_file(tmp_path: Path, enc_handler: EncHandler) -> None:
    """A config that can't become JSON doesn't damage the file on disk."""
    path = tmp_path / "config.enc"
    config = ProjectConfig("office")
    config.save(path, enc_handler)
    old_content = path.read_bytes()
    config.ssh_port = Path("not valid in JSON")
    with pytest.raises(TypeError):
        config.save(path, enc_handler)
    assert path.read_bytes() == old_content


def test_load_returns_the_saved_config(tmp_path: Path, enc_handler: EncHandler) -> None:
    """A config is the same after saving and loading."""
    path = tmp_path / "config.enc"
    config = ProjectConfig("office", ssh_port=2222)
    config.save(path, enc_handler)
    assert ProjectConfig.load(path, enc_handler) == config
    assert config.load(path, enc_handler) == config  # a staticmethod also works on an object


def test_save_to_missing_folder_raises(tmp_path: Path, enc_handler: EncHandler) -> None:
    """Save does not create folders."""
    with pytest.raises(FileNotFoundError):
        ProjectConfig("office").save(tmp_path / "missing" / "config.enc", enc_handler)


@dataclass
class FakeHostScan(Scan):
    """A minimal subclass, standing in for a real scan."""

    host_ip: str


@pytest.fixture
def created(tmp_path: Path) -> Project:
    """A project that has been created in a temporary folder."""
    return Project.create(tmp_path / "bank", ProjectConfig("bank"), PROJECT_PASSWORD)


@pytest.fixture(autouse=True)
def known_fake_scan(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make the fake scan a known type, only while each test runs."""
    monkeypatch.setitem(SCAN_TYPES, "FakeHostScan", FakeHostScan)


@pytest.fixture
def host() -> Host:
    """A host with fake passwords."""
    return Host("192.0.2.11", "auditor", "fake-login", enable_password="fake-enable")


def test_create_makes_the_folders_and_config(created: Project) -> None:
    """A new project has its folders and a saved config."""
    for folder in ("logs", "configs", "scans"):
        assert (created.path / folder).is_dir()
    assert ProjectConfig.load(created.path / "config.enc", created.enc_handler) == created.config


def test_hosts_survive_save_and_load(created: Project, host: Host) -> None:
    """All fields are restored, also the passwords and a missing enable password."""
    no_enable = Host("192.0.2.12", "auditor", "fake-login", privilege_level=15)
    created.hosts = [host, no_enable]
    created.save_hosts()
    created.hosts = []
    created.load_hosts()
    assert created.hosts == [host, no_enable]


@pytest.mark.parametrize("commands", [None, [], ["show version", "show vlan"]])
def test_available_commands_survive_save_and_load(
    created: Project, host: Host, commands: list[str] | None
) -> None:
    """Not checked, none available and some available all load back as they were."""
    host.available_commands = commands
    created.hosts = [host]
    created.save_hosts()
    created.load_hosts()
    assert created.hosts[0].available_commands == commands


def test_ssh_host_public_key_survives_save_and_load(created: Project, host: Host) -> None:
    """A stored device key is saved in hosts.enc and loaded back, so the next connection can compare it."""
    key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILXn3Hs0KR+nnYaizLQC/nWHbFC0nEARO5iYEhJYzrhv"
    host.ssh_host_public_key = key
    created.hosts = [host]
    created.save_hosts()
    created.hosts = []
    created.load_hosts()
    assert created.hosts[0].ssh_host_public_key == key


def test_hosts_with_the_old_accept_field_are_damaged(created: Project) -> None:
    """The setting moved to ProjectConfig, so a hosts.enc that still has it on a host doesn't load."""
    write_encrypted(
        created.path / "hosts.enc",
        '[{"ip": "192.0.2.11", "ssh_username": "auditor", "ssh_password": "fake-login",'
        ' "accept_unknown_host_key": true}]',
        created.enc_handler,
    )
    with pytest.raises(ValueError, match="hosts.enc is damaged"):
        created.load_hosts()


def test_load_hosts_without_a_file_gives_no_hosts(created: Project, host: Host) -> None:
    """A project without saved hosts has none."""
    created.hosts = [host]
    created.load_hosts()
    assert created.hosts == []


def test_load_hosts_twice_does_not_duplicate(created: Project, host: Host) -> None:
    """Loading replaces the list of hosts."""
    created.hosts = [host]
    created.save_hosts()
    created.load_hosts()
    created.load_hosts()
    assert created.hosts == [host]


def test_load_hosts_rejects_broken_json(created: Project) -> None:
    """A damaged file is an error, not an empty project."""
    (created.path / "hosts.enc").write_text("broken", encoding="utf-8")
    with pytest.raises(ValueError, match="hosts.enc is damaged"):
        created.load_hosts()


def test_load_scans_restores_a_base_scan(created: Project) -> None:
    """A saved scan gets its time back."""
    scan = Scan()
    scan.write(created.path / "scans", created.enc_handler)
    created.load_scans()
    assert [loaded.performed_at for loaded in created.scans] == [scan.performed_at]


def test_load_scans_without_a_folder_gives_no_scans(tmp_path: Path, enc_handler: EncHandler) -> None:
    """A missing scans folder is not an error."""
    project = Project(tmp_path, ProjectConfig("office"), enc_handler)
    project.load_scans()
    assert project.scans == []


def test_load_restores_config_hosts_and_scans(created: Project, host: Host) -> None:
    """Loading brings back all parts of a project."""
    created.hosts = [host]
    created.save_hosts()
    scan = Scan()
    scan.write(created.path / "scans", created.enc_handler)

    loaded = Project.load(created.path, PROJECT_PASSWORD)
    assert loaded.config == created.config
    assert loaded.hosts == [host]
    assert [s.performed_at for s in loaded.scans] == [scan.performed_at]


def test_create_writes_the_salt_file(created: Project) -> None:
    """The salt file is what makes the key again on load, so a new project has one."""
    assert (created.path / SALT_FILE).is_file()
    assert EncHandler.load(created.path / SALT_FILE, PROJECT_PASSWORD).salt == created.enc_handler.salt


def test_create_does_not_keep_the_password(created: Project) -> None:
    """The project only has the key, and no file contains the password."""
    assert PROJECT_PASSWORD not in repr(created)
    for file in created.path.rglob("*"):
        if file.is_file():
            assert PROJECT_PASSWORD.encode("utf-8") not in file.read_bytes()


def test_two_projects_with_the_same_password_get_different_salts(created: Project, tmp_path: Path) -> None:
    """Each project has its own salt, so the same password gives another key."""
    other = Project.create(tmp_path / "school", ProjectConfig("school"), PROJECT_PASSWORD)
    assert other.enc_handler.salt != created.enc_handler.salt


def test_load_with_the_wrong_password_raises(created: Project) -> None:
    """A wrong password is noticed on config.enc, the first file decrypted, and is not called damage there."""
    with pytest.raises(ValueError, match="Wrong password") as error:
        Project.load(created.path, "wrong-fake-password")
    assert "config.enc is damaged" not in str(error.value)


def test_load_with_the_wrong_password_writes_nothing_to_the_log(created: Project) -> None:
    """A wrong key can't write entries that the right key could read."""
    with pytest.raises(ValueError):
        Project.load(created.path, "wrong-fake-password")
    created.log.load(created.enc_handler)
    assert [e.message for e in created.log.entries] == ["Project created"]


def test_load_without_a_salt_file_raises_file_not_found(created: Project) -> None:
    """Without the salt the key can't be made again."""
    (created.path / SALT_FILE).unlink()
    with pytest.raises(FileNotFoundError):
        Project.load(created.path, PROJECT_PASSWORD)


def test_create_with_an_empty_password_raises(tmp_path: Path) -> None:
    """A project can't be created without a password."""
    with pytest.raises(ValueError, match="Password"):
        Project.create(tmp_path / "bank", ProjectConfig("bank"), "")


def test_load_missing_project_raises(tmp_path: Path) -> None:
    """A folder that doesn't exist can't be loaded."""
    with pytest.raises(FileNotFoundError):
        Project.load(tmp_path / "missing", PROJECT_PASSWORD)


def test_saved_hosts_do_not_expose_passwords(created: Project, host: Host) -> None:
    """No file in the project contains a readable password."""
    created.hosts = [host]
    created.save_hosts()
    for file in created.path.rglob("*"):
        if file.is_file():
            assert b"fake-login" not in file.read_bytes()
            assert b"fake-enable" not in file.read_bytes()


def test_create_does_not_overwrite_a_project(created: Project) -> None:
    """Creating where a project already exists leaves that project intact."""
    with pytest.raises(FileExistsError):
        Project.create(created.path, ProjectConfig("school"), PROJECT_PASSWORD)
    assert ProjectConfig.load(created.path / "config.enc", created.enc_handler).name == "bank"


def test_load_scans_restores_a_subclass(created: Project) -> None:
    """A scan loads as the class that wrote it."""
    FakeHostScan("192.0.2.11").write(created.path / "scans", created.enc_handler)
    created.load_scans()
    assert isinstance(created.scans[0], FakeHostScan)


def test_scan_file_cannot_call_other_functions(
    created: Project, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The type in a scan file can only ever name a scan class."""
    calls = []
    monkeypatch.setattr(project_module, "helper", lambda **args: calls.append(args), raising=False)
    content = {"type": "helper", "performed_at": "2026-01-02T03:04:05"}
    write_encrypted(created.path / "scans" / "forged.scan.enc", json.dumps(content), created.enc_handler)
    with pytest.raises(ValueError):
        created.load_scans()
    assert calls == []


def test_load_scans_restores_a_static_scan(created: Project) -> None:
    """A StaticScan comes back as a StaticScan with the same outputs and errors."""
    outputs = {"192.0.2.11": {"show version": "Cisco IOS Software"}}
    errors = {"192.0.2.12": "Timed out"}
    StaticScan(outputs=outputs, errors=errors).write(created.path / "scans", created.enc_handler)
    created.load_scans()
    loaded = created.scans[0]
    assert isinstance(loaded, StaticScan)
    assert loaded.outputs == outputs
    assert loaded.errors == errors


def test_add_scan_writes_keeps_and_logs_it(created: Project) -> None:
    """An added scan is a file in scans/, in memory, in the log, and back after loading."""
    scan = StaticScan(outputs={"192.0.2.11": {"show version": "Cisco IOS Software"}})
    path = created.add_scan(scan)
    assert path.parent == created.path / "scans" and path.is_file()
    assert created.scans == [scan]
    last = created.log.entries[-1]
    assert last.message == f"StaticScan: 1 hosts, 0 could not connect, 0 commands failed, saved as {path.name}"
    assert last.category == LogCategory.SCAN
    loaded = Project.load(created.path, PROJECT_PASSWORD).scans
    assert len(loaded) == 1 and isinstance(loaded[0], StaticScan)
    assert loaded[0].outputs == scan.outputs


def test_add_scan_that_cant_be_written_is_not_kept_or_logged(created: Project) -> None:
    """If the file can't be written, memory and log stay as they were."""
    entries_before = len(created.log.entries)
    created.path = created.path / "missing"  # writing now fails: scans/ can't be made in a missing folder
    with pytest.raises(OSError):
        created.add_scan(StaticScan())
    assert created.scans == []
    assert len(created.log.entries) == entries_before


@pytest.fixture
def no_advisory_data(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Point check() at an empty advisories folder, never the real ~/.netaudit: the vulnerability rule is skipped."""
    monkeypatch.setattr(netaudit.scans.scans, "ADVISORIES_FOLDER", tmp_path / "advisories")


def test_check_scan_finds_and_logs_the_findings(created: Project, no_advisory_data: None) -> None:
    """The scan gets its findings, and one CHECK line names the file and counts them."""
    scan = StaticScan(outputs={"192.0.2.11": {"show version": "Configuration register is 0x2142"}})
    path = created.add_scan(scan)
    created.check_scan(scan)
    assert [finding.rule for finding in scan.findings] == ["config-register"]
    last = created.log.entries[-1]
    assert last.message == f"Checked {path.name}: 1 finding: 1 HIGH"
    assert last.category == LogCategory.CHECK
    assert last.level == LogLevel.INFO


def test_check_scan_of_an_unsaved_scan_names_its_type(created: Project, no_advisory_data: None) -> None:
    """A scan that was never written has no file name: the log line says which kind of scan it was."""
    created.check_scan(Scan())
    assert created.log.entries[-1].message == "Checked a Scan: no findings"


def test_check_scan_one_host_checks_and_logs_only_that_host(created: Project, no_advisory_data: None) -> None:
    """With host_ip, only that host gets findings, and the log line names it."""
    scan = StaticScan(
        outputs={
            "192.0.2.11": {"show version": "Configuration register is 0x2142"},
            "192.0.2.12": {"show version": "Configuration register is 0x2142"},
        }
    )
    path = created.add_scan(scan)
    created.check_scan(scan, "192.0.2.11")
    assert [finding.host_ip for finding in scan.findings] == ["192.0.2.11"]
    assert created.log.entries[-1].message == f"Checked {path.name} for 192.0.2.11: 1 finding: 1 HIGH"


def test_check_scan_of_a_host_not_in_the_scan_is_refused(created: Project, no_advisory_data: None) -> None:
    """An IP the scan has no data for is a ValueError, not "no findings": nothing is checked or logged."""
    scan = StaticScan(outputs={"192.0.2.11": {"show version": "Configuration register is 0x2142"}})
    created.check_scan(scan)  # findings from an earlier check stay as they were
    entries_before = len(created.log.entries)
    with pytest.raises(ValueError, match="The scan has no data for 192.0.2.99"):
        created.check_scan(scan, "192.0.2.99")
    assert len(scan.findings) == 1
    assert len(created.log.entries) == entries_before


def test_check_scan_of_a_host_that_only_failed_to_connect(created: Project, no_advisory_data: None) -> None:
    """A host in errors is in the scan: it is checked (nothing to find) and logged, not refused."""
    scan = StaticScan(errors={"192.0.2.12": "Timed out"})
    created.check_scan(scan, "192.0.2.12")
    assert created.log.entries[-1].message == "Checked a StaticScan for 192.0.2.12: no findings"


def test_check_scan_that_fails_logs_nothing(created: Project, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """A damaged index.json makes check() raise ValueError: the error goes up and no CHECK line is written."""
    folder = tmp_path / "advisories"
    folder.mkdir()
    (folder / "index.json").write_text("not json")
    monkeypatch.setattr(netaudit.scans.scans, "ADVISORIES_FOLDER", folder)
    entries_before = len(created.log.entries)
    with pytest.raises(ValueError):
        created.check_scan(StaticScan(outputs={"192.0.2.11": {"show version": "Cisco IOS Software"}}))
    assert len(created.log.entries) == entries_before


def test_load_scans_twice_does_not_duplicate(created: Project) -> None:
    """Loading replaces the list of scans."""
    Scan().write(created.path / "scans", created.enc_handler)
    created.load_scans()
    created.load_scans()
    assert len(created.scans) == 1


def test_loaded_scan_path_is_the_file_it_came_from(created: Project) -> None:
    """A scan file can't claim to be located somewhere else."""
    content = {"type": "Scan", "performed_at": "2026-01-02T03:04:05", "path": "somewhere/else"}
    file = created.path / "scans" / "forged.scan.enc"
    write_encrypted(file, json.dumps(content), created.enc_handler)
    created.load_scans()
    assert created.scans[0].path == file


def test_load_scans_returns_oldest_first(created: Project) -> None:
    """Scans are in the order they were performed."""
    older = FakeHostScan("192.0.2.11", performed_at=datetime(2025, 1, 1))
    newer = Scan(performed_at=datetime(2026, 1, 1))
    newer.write(created.path / "scans", created.enc_handler)
    older.write(created.path / "scans", created.enc_handler)
    created.load_scans()
    assert created.scans == [older, newer]


def test_load_scans_ignores_other_json_files(created: Project) -> None:
    """Only *.scan.enc files are scans."""
    write_encrypted(created.path / "scans" / "notes.json", "{}", created.enc_handler)
    created.load_scans()
    assert created.scans == []


@pytest.mark.parametrize("content", ["{}", '""', "5", "null"])
def test_load_hosts_rejects_json_that_is_not_a_list(created: Project, content: str) -> None:
    """Valid JSON of the wrong shape is an error."""
    write_encrypted(created.path / "hosts.enc", content, created.enc_handler)
    with pytest.raises(ValueError):
        created.load_hosts()


def test_failed_load_changes_nothing(created: Project, host: Host, tmp_path: Path) -> None:
    """If any part can't be loaded, the open project is left as it was."""
    broken = Project.create(tmp_path / "school", ProjectConfig("school"), PROJECT_PASSWORD)
    (broken.path / "hosts.enc").write_text("broken", encoding="utf-8")
    created.hosts = [host]
    with pytest.raises(ValueError):
        created = Project.load(broken.path, PROJECT_PASSWORD)
    assert created.path == tmp_path / "bank"
    assert created.config.name == "bank"
    assert created.hosts == [host]


def test_new_project_has_a_log_but_no_file(tmp_path: Path, enc_handler: EncHandler) -> None:
    """Making a Project object attaches its log without touching the disk."""
    project = Project(tmp_path, ProjectConfig("office"), enc_handler)
    assert project.log.path == tmp_path / "logs" / "project.log"
    assert project.log.entries == []
    assert not project.log.path.exists()


def test_create_logs_that_the_project_was_created(created: Project) -> None:
    """The first entry of a new project is its creation, in memory and in the file."""
    assert [e.message for e in created.log.entries] == ["Project created"]
    fresh = ProjectLog(created.log.path)
    fresh.load(created.enc_handler)
    assert fresh.entries == created.log.entries


def test_load_reads_the_log_and_logs_the_load(created: Project) -> None:
    """Loading brings back earlier entries and adds one for this load."""
    loaded = Project.load(created.path, PROJECT_PASSWORD)
    assert [e.message for e in loaded.log.entries] == ["Project created", "Project loaded"]


def test_failed_load_does_not_write_to_the_log(created: Project) -> None:
    """A project that can't be loaded isn't logged as loaded."""
    (created.path / "hosts.enc").write_text("broken", encoding="utf-8")
    with pytest.raises(ValueError):
        Project.load(created.path, PROJECT_PASSWORD)
    created.log.load(created.enc_handler)
    assert [e.message for e in created.log.entries] == ["Project created"]


def test_new_project_is_missing_no_folders(created: Project) -> None:
    """Create makes every project folder."""
    assert created.missing_folders() == []


def test_missing_folders_are_listed(created: Project) -> None:
    """Only the folders that don't exist are returned."""
    (created.path / "configs").rmdir()
    (created.path / "scans").rmdir()
    assert created.missing_folders() == ["configs", "scans"]


def test_load_recreates_logs_and_warns(created: Project) -> None:
    """A project without its logs folder still loads, and the log says what happened."""
    for file in (created.path / "logs").iterdir():
        file.unlink()
    (created.path / "logs").rmdir()
    loaded = Project.load(created.path, PROJECT_PASSWORD)
    assert (created.path / "logs").is_dir()
    assert [e.message for e in loaded.log.entries] == [
        "Folder logs/ was missing and was created",
        "Project loaded",
    ]
    assert loaded.log.entries[0].level == LogLevel.WARNING


def test_load_warns_about_other_missing_folders_without_creating_them(created: Project) -> None:
    """Folders other than logs are only reported. Creating them is the user's choice."""
    (created.path / "scans").rmdir()
    loaded = Project.load(created.path, PROJECT_PASSWORD)
    assert not (created.path / "scans").exists()
    assert loaded.log.entries[-2].message == "Folder scans/ is missing"
    assert loaded.log.entries[-2].level == LogLevel.WARNING


def test_load_of_a_folder_that_is_not_a_project_creates_nothing(tmp_path: Path) -> None:
    """Without config.enc, load fails before it creates any folder."""
    with pytest.raises(FileNotFoundError):
        Project.load(tmp_path, PROJECT_PASSWORD)
    assert list(tmp_path.iterdir()) == []


def test_create_missing_folders_creates_and_logs_them(created: Project) -> None:
    """After creating, nothing is missing, and the log names each created folder."""
    (created.path / "configs").rmdir()
    (created.path / "scans").rmdir()
    created.create_missing_folders()
    assert created.missing_folders() == []
    assert [e.message for e in created.log.entries[-2:]] == [
        "Created missing folder configs/",
        "Created missing folder scans/",
    ]


def test_create_missing_folders_with_nothing_missing_does_nothing(created: Project) -> None:
    """No folders to create means no log entries either."""
    before = list(created.log.entries)
    created.create_missing_folders()
    assert created.log.entries == before


def test_new_and_complete_project_has_no_issues(created: Project) -> None:
    """Nothing is wrong with a project that was just created, or loaded with all its folders."""
    assert created.issues == {}
    assert Project.load(created.path, PROJECT_PASSWORD).issues == {}


def test_load_reports_missing_folders_as_an_issue(created: Project) -> None:
    """The menu can see which folders are missing without reading the log."""
    (created.path / "configs").rmdir()
    (created.path / "scans").rmdir()
    loaded = Project.load(created.path, PROJECT_PASSWORD)
    assert loaded.issues == {ProjectIssue.MISSING_FOLDER: ["configs", "scans"]}


def test_recreated_logs_folder_is_not_an_issue(created: Project) -> None:
    """Load fixes a missing logs folder itself, so nothing is left to decide."""
    for file in (created.path / "logs").iterdir():
        file.unlink()
    (created.path / "logs").rmdir()
    assert Project.load(created.path, PROJECT_PASSWORD).issues == {}


def test_create_missing_folders_clears_the_issue(created: Project) -> None:
    """Once the folders exist, the issue is gone."""
    (created.path / "scans").rmdir()
    loaded = Project.load(created.path, PROJECT_PASSWORD)
    loaded.create_missing_folders()
    assert loaded.issues == {}


@pytest.mark.parametrize("name", ["office", "Västerås lab", "a" * 64])
def test_valid_project_name_is_accepted(name: str) -> None:
    """Any printable name up to 64 characters is fine, also with spaces and non-ASCII letters."""
    assert ProjectConfig(name).name == name


@pytest.mark.parametrize("name", ["", "   ", "office\nreload", "a" * 65, None, 5])
def test_invalid_project_name_raises(name: object) -> None:
    """A project name is printable text, not empty and not too long."""
    with pytest.raises(ValueError):
        ProjectConfig(name)  # type: ignore[arg-type]


@pytest.mark.parametrize("port", [1, 22, 65535])
def test_valid_ssh_port_is_accepted(port: int) -> None:
    """Every TCP port number can be used for SSH."""
    assert ProjectConfig("office", ssh_port=port).ssh_port == port


@pytest.mark.parametrize("port", [0, 65536, -22, 22.0, True, "22", None])
def test_invalid_ssh_port_raises(port: object) -> None:
    """A port is a whole number from 1 to 65535."""
    with pytest.raises(ValueError):
        ProjectConfig("office", ssh_port=port)  # type: ignore[arg-type]


@pytest.mark.parametrize("timeout", [0, 301, 1.5, True, "10", None])
def test_invalid_ssh_timeout_raises(timeout: object) -> None:
    """A timeout is a whole number of seconds from 1 to 300."""
    with pytest.raises(ValueError):
        ProjectConfig("office", ssh_timeout=timeout)  # type: ignore[arg-type]


@pytest.mark.parametrize("created", ["yesterday", "2026-01-02", "2026-13-01 00:00:00", None])
def test_invalid_created_time_raises(created: object) -> None:
    """The created time must be in the format current_timestamp writes."""
    with pytest.raises(ValueError):
        ProjectConfig("office", created_time=created)  # type: ignore[arg-type]


def test_loading_a_config_with_a_bad_value_raises(tmp_path: Path, enc_handler: EncHandler) -> None:
    """A hand-edited config.enc is checked when it's loaded."""
    path = tmp_path / "config.enc"
    ProjectConfig("office").save(path, enc_handler)
    data = json.loads(read_decrypted(path, enc_handler))
    data["ssh_port"] = 99999
    write_encrypted(path, json.dumps(data), enc_handler)
    with pytest.raises(ValueError):
        ProjectConfig.load(path, enc_handler)


def test_add_host_saves_and_logs_it(created: Project, host: Host) -> None:
    """An added host is in memory, in hosts.enc, and in the log."""
    created.add_host(host)
    assert created.hosts == [host]
    assert Project.load(created.path, PROJECT_PASSWORD).hosts == [host]
    assert created.log.entries[-1].message == "Added host 192.0.2.11"


def test_add_host_with_an_existing_ip_raises(created: Project, host: Host) -> None:
    """Two hosts can't share an IP, and the first one is kept."""
    created.add_host(host)
    other = Host("192.0.2.11", "other", "fake-other")
    with pytest.raises(ValueError):
        created.add_host(other)
    assert created.hosts == [host]


def test_add_host_that_cant_be_saved_is_taken_out(tmp_path: Path, host: Host, enc_handler: EncHandler) -> None:
    """If hosts.enc can't be written, the host isn't kept in memory either."""
    project = Project(tmp_path / "missing", ProjectConfig("office"), enc_handler)
    with pytest.raises(OSError):
        project.add_host(host)
    assert project.hosts == []


def test_remove_host_saves_logs_and_returns_it(created: Project, host: Host) -> None:
    """A removed host is gone from memory and from hosts.enc, and is returned."""
    second = Host("192.0.2.12", "auditor", "fake-login")
    created.add_host(host)
    created.add_host(second)
    assert created.remove_host("192.0.2.11") == host
    assert created.hosts == [second]
    assert Project.load(created.path, PROJECT_PASSWORD).hosts == [second]
    assert created.log.entries[-1].message == "Removed host 192.0.2.11"


def test_remove_unknown_host_raises(created: Project, host: Host) -> None:
    """Removing an IP that isn't there is an error, and nothing changes."""
    created.add_host(host)
    with pytest.raises(ValueError):
        created.remove_host("192.0.2.99")
    assert created.hosts == [host]


def test_remove_host_that_cant_be_saved_is_put_back(created: Project, host: Host) -> None:
    """If hosts.enc can't be written, the host stays, in the same place."""
    second = Host("192.0.2.12", "auditor", "fake-login")
    created.add_host(host)
    created.add_host(second)
    created.path = created.path / "missing"  # saving now fails
    with pytest.raises(OSError):
        created.remove_host("192.0.2.11")
    assert created.hosts == [host, second]


def new_key_text() -> str:
    """Return a new, valid Ed25519 public key as Host stores it: "ssh-ed25519 AAAA..."."""
    public_key = Ed25519PrivateKey.generate().public_key()
    return public_key.public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()


def test_set_host_key_stores_saves_and_logs_it(created: Project, host: Host) -> None:
    """The key is on the host, in hosts.enc, and logged as a SECURITY event."""
    created.add_host(host)
    key = new_key_text()
    created.set_host_key("192.0.2.11", key)
    assert host.ssh_host_public_key == key
    assert Project.load(created.path, PROJECT_PASSWORD).hosts[0].ssh_host_public_key == key
    last = created.log.entries[-1]
    assert last.message == "Stored SSH host key of 192.0.2.11 (ssh-ed25519)"
    assert last.category == LogCategory.HOST
    assert last.level == LogLevel.SECURITY


def test_set_host_key_of_unknown_ip_raises(created: Project, host: Host) -> None:
    """There must be a host to store the key on."""
    created.add_host(host)
    with pytest.raises(ValueError, match="No host"):
        created.set_host_key("192.0.2.99", new_key_text())


def test_set_host_key_never_replaces_a_stored_key(created: Project, host: Host) -> None:
    """A second key for the same host is refused, and the first one is kept."""
    created.add_host(host)
    first = new_key_text()
    created.set_host_key("192.0.2.11", first)
    with pytest.raises(ValueError, match="already has a stored host key"):
        created.set_host_key("192.0.2.11", new_key_text())
    assert host.ssh_host_public_key == first


@pytest.mark.parametrize("key", ["not a key", "ssh-dss AAAAB3NzaC1kc3M=", ""])
def test_set_host_key_refuses_an_invalid_key(created: Project, host: Host, key: str) -> None:
    """Assigning skips Host.__post_init__, so set_host_key checks the key itself."""
    created.add_host(host)
    with pytest.raises(ValueError, match="Invalid SSH host public key"):
        created.set_host_key("192.0.2.11", key)
    assert host.ssh_host_public_key is None


def test_set_host_key_that_cant_be_saved_is_taken_off(created: Project, host: Host) -> None:
    """If hosts.enc can't be written, the host has no key in memory either, and nothing is logged."""
    created.add_host(host)
    entries_before = len(created.log.entries)
    created.path = created.path / "missing"  # saving now fails
    with pytest.raises(OSError):
        created.set_host_key("192.0.2.11", new_key_text())
    assert host.ssh_host_public_key is None
    assert len(created.log.entries) == entries_before


def test_load_hosts_with_duplicate_ips_raises(created: Project, host: Host) -> None:
    """A hosts.enc edited to have the same IP twice doesn't load."""
    created.hosts = [host, Host("192.0.2.11", "other", "fake-other")]
    created.save_hosts()
    with pytest.raises(ValueError):
        created.load_hosts()


@pytest.mark.parametrize(
    "content",
    ["not json", "[1, 2]", '{"name": "office", "colour": "red"}', '{"ssh_port": 22}', '{"name": "office", "ssh_port": 0}'],
)
def test_damaged_config_names_the_file(tmp_path: Path, content: str, enc_handler: EncHandler) -> None:
    """Every kind of damage in config.enc is a ValueError that says which file it is."""
    path = tmp_path / "config.enc"
    write_encrypted(path, content, enc_handler)
    with pytest.raises(ValueError, match="config.enc is damaged"):
        ProjectConfig.load(path, enc_handler)


def test_missing_config_is_still_file_not_found(tmp_path: Path, enc_handler: EncHandler) -> None:
    """A missing file isn't damage: it stays a FileNotFoundError."""
    with pytest.raises(FileNotFoundError):
        ProjectConfig.load(tmp_path / "config.enc", enc_handler)


@pytest.mark.parametrize(
    "content",
    [
        "not json",
        '{"ip": "192.0.2.11"}',  # not a list
        '["192.0.2.11"]',  # a list, but not of hosts
        '[{"ip": "192.0.2.11", "ssh_username": "a", "ssh_password": "b", "colour": "red"}]',  # unknown field
        '[{"ip": "192.0.2.11", "ssh_username": "a"}]',  # missing field
        '[{"ip": "999.0.2.11", "ssh_username": "a", "ssh_password": "b"}]',  # invalid value
    ],
)
def test_damaged_hosts_name_the_file_and_change_nothing(created: Project, host: Host, content: str) -> None:
    """Every kind of damage in hosts.enc is a ValueError naming the file, and the hosts in memory stay."""
    created.hosts = [host]
    write_encrypted(created.path / "hosts.enc", content, created.enc_handler)
    with pytest.raises(ValueError, match="hosts.enc is damaged"):
        created.load_hosts()
    assert created.hosts == [host]


@pytest.mark.parametrize(
    "content",
    [
        "not json",
        "[]",  # not a scan
        '{"performed_at": "2026-01-02T03:04:05"}',  # no type
        '{"type": "Scan"}',  # no time
        '{"type": "Scan", "performed_at": "yesterday"}',  # bad time
        '{"type": "Scan", "performed_at": "2026-01-02T03:04:05", "colour": "red"}',  # unknown field
        '{"type": "Nope", "performed_at": "2026-01-02T03:04:05"}',  # unknown type
    ],
)
def test_damaged_scan_names_the_file(created: Project, content: str) -> None:
    """Every kind of damage in a scan file is a ValueError that says which file it is."""
    write_encrypted(created.path / "scans" / "bad.scan.enc", content, created.enc_handler)
    with pytest.raises(ValueError, match="bad.scan.enc is damaged"):
        created.load_scans()


def test_hosts_file_that_cant_be_decrypted_names_the_file(created: Project) -> None:
    """Once config.enc was decrypted the password is right, so a hosts.enc that fails is damaged."""
    (created.path / "hosts.enc").write_text("not a token", encoding="utf-8")
    with pytest.raises(ValueError, match="hosts.enc is damaged: Wrong password, or the file is damaged"):
        created.load_hosts()


def test_load_of_damaged_project_names_the_file(created: Project) -> None:
    """Project.load passes the clear error on."""
    (created.path / "hosts.enc").write_text("broken", encoding="utf-8")
    with pytest.raises(ValueError, match="hosts.enc is damaged"):
        Project.load(created.path, PROJECT_PASSWORD)


class FakeDevices:
    """Stands in for NetauditSSH: devices that log in fine, unless their IP is in failing.

    A device with a key offers it to the HostKeyPolicy, as Paramiko would at the first connection."""

    failing: set[str] = set()  # IPs whose login fails
    keys: dict[str, str] = {}  # IP -> the key text that device sends
    failing_commands: set[str] = set()  # IPs where every command times out
    hostnames: dict[str, str] = {}  # IP -> the name that device prints in show version
    privilege_levels: dict[str, int] = {}  # IP -> the level that device prints in show privilege

    def __init__(self, host_key_policy: Any, **netmiko_args: Any) -> None:
        """Offer the device's key to the policy, then fail or succeed."""
        ip = netmiko_args["host"]
        if ip in self.keys:
            key_type, key_data = self.keys[ip].split(" ")
            key = paramiko.PKey.from_type_string(key_type, base64.b64decode(key_data))
            host_key_policy.missing_host_key(paramiko.SSHClient(), ip, key)
        if ip in self.failing:
            raise OSError("Socket is closed")
        self.ip = ip

    def send_command(self, command: str) -> str:
        """Answer with made-up output, or time out on a device in failing_commands.
        show version and show privilege print the device's name and level if it has one in the tables."""
        if self.ip in self.failing_commands:
            raise ReadTimeout("Pattern not detected")
        if command == "show version" and self.ip in self.hostnames:
            return f"{self.hostnames[self.ip]} uptime is 1 minute\n"
        if command == "show privilege" and self.ip in self.privilege_levels:
            return f"Current privilege level is {self.privilege_levels[self.ip]}\n"
        return f"output of {command} on {self.ip}"

    def disconnect(self) -> None:
        """Nothing to close."""


@pytest.fixture
def fake_devices(monkeypatch: pytest.MonkeyPatch) -> type[FakeDevices]:
    """Make Connection log in to FakeDevices instead of the network. Each test starts with none failing."""
    monkeypatch.setattr(FakeDevices, "failing", set())
    monkeypatch.setattr(FakeDevices, "keys", {})
    monkeypatch.setattr(FakeDevices, "failing_commands", set())
    monkeypatch.setattr(FakeDevices, "hostnames", {})
    monkeypatch.setattr(FakeDevices, "privilege_levels", {})
    monkeypatch.setattr(connection_module, "NetauditSSH", FakeDevices)
    return FakeDevices


def test_check_connectivity_with_every_host_reachable(created: Project, host: Host, fake_devices: Any) -> None:
    """Every host is None (OK), and nothing is logged as a warning."""
    second = Host("192.0.2.12", "auditor", "fake-login")
    created.add_host(host)
    created.add_host(second)
    entries_before = len(created.log.entries)
    created.check_connectivity(None)
    assert created.connectivity == {"192.0.2.11": None, "192.0.2.12": None}
    assert len(created.log.entries) == entries_before


def test_check_connectivity_records_a_failed_host_and_goes_on(
    created: Project, host: Host, fake_devices: Any
) -> None:
    """The failed host gets its reason and a WARNING, and the next host is still checked."""
    second = Host("192.0.2.12", "auditor", "fake-login")
    created.add_host(host)
    created.add_host(second)
    fake_devices.failing = {"192.0.2.11"}
    created.check_connectivity(None)
    assert created.connectivity == {
        "192.0.2.11": "Could not connect to 192.0.2.11: Socket is closed",
        "192.0.2.12": None,
    }
    last = created.log.entries[-1]
    assert last.message == "Could not connect to 192.0.2.11: Socket is closed"
    assert last.level == LogLevel.WARNING


def test_check_connectivity_stores_a_key_trusted_on_the_way(created: Project, host: Host, fake_devices: Any) -> None:
    """A first-time key the user trusts is stored on the host and in hosts.enc."""
    created.add_host(host)
    key = new_key_text()
    fake_devices.keys = {"192.0.2.11": key}
    created.check_connectivity(lambda ip, fingerprint: True)
    assert created.connectivity == {"192.0.2.11": None}
    assert host.ssh_host_public_key == key
    assert Project.load(created.path, PROJECT_PASSWORD).hosts[0].ssh_host_public_key == key


def test_check_connectivity_doesnt_store_a_key_when_the_login_fails(
    created: Project, host: Host, fake_devices: Any
) -> None:
    """The key is trusted first, but the login fails after: not stored, so it is asked again next time."""
    created.add_host(host)
    fake_devices.keys = {"192.0.2.11": new_key_text()}
    fake_devices.failing = {"192.0.2.11"}
    created.check_connectivity(lambda ip, fingerprint: True)
    assert created.connectivity["192.0.2.11"] is not None
    assert host.ssh_host_public_key is None


def test_check_connectivity_starts_fresh(created: Project, host: Host, fake_devices: Any) -> None:
    """An IP from an earlier check that isn't a host any more is gone after the next check."""
    created.add_host(host)
    created.connectivity = {"192.0.2.99": None}
    created.check_connectivity(None)
    assert created.connectivity == {"192.0.2.11": None}


def test_check_connectivity_stores_the_hostname_and_level(created: Project, host: Host, fake_devices: Any) -> None:
    """Name and level are on the host, in hosts.enc, and logged as new."""
    created.add_host(host)
    fake_devices.hostnames = {"192.0.2.11": "SW1"}
    fake_devices.privilege_levels = {"192.0.2.11": 15}
    created.check_connectivity(None)
    assert host.hostname == "SW1"
    assert host.privilege_level == 15
    loaded = Project.load(created.path, PROJECT_PASSWORD).hosts[0]
    assert (loaded.hostname, loaded.privilege_level) == ("SW1", 15)
    messages = [entry.message for entry in created.log.entries[-2:]]
    assert messages == [
        "Hostname of 192.0.2.11 is SW1 (was not read yet)",
        "Privilege level of 192.0.2.11 is 15 (was not read yet)",
    ]


def test_check_connectivity_saves_the_hosts_once(
    created: Project, host: Host, fake_devices: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two hosts with a new name and level each: one save."""
    created.add_host(host)
    created.add_host(Host("192.0.2.12", "auditor", "fake-login"))
    fake_devices.hostnames = {"192.0.2.11": "SW1", "192.0.2.12": "SW2"}
    fake_devices.privilege_levels = {"192.0.2.11": 15, "192.0.2.12": 1}
    saves = []
    monkeypatch.setattr(created, "save_hosts", lambda: saves.append(1))
    created.check_connectivity(None)
    assert len(saves) == 1


def test_check_connectivity_same_values_save_and_log_nothing(
    created: Project, host: Host, fake_devices: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The name and level the host already has: no save, no log line."""
    created.add_host(host)
    host.hostname = "SW1"
    host.privilege_level = 15
    fake_devices.hostnames = {"192.0.2.11": "SW1"}
    fake_devices.privilege_levels = {"192.0.2.11": 15}
    saves = []
    monkeypatch.setattr(created, "save_hosts", lambda: saves.append(1))
    entries_before = len(created.log.entries)
    created.check_connectivity(None)
    assert saves == []
    assert len(created.log.entries) == entries_before


def test_check_connectivity_logs_a_change(created: Project, host: Host, fake_devices: Any) -> None:
    """A device renamed, and its user's level lowered, since the last check: new values, old ones in the log."""
    created.add_host(host)
    host.hostname = "SW1"
    host.privilege_level = 15
    fake_devices.hostnames = {"192.0.2.11": "CORE-SW1"}
    fake_devices.privilege_levels = {"192.0.2.11": 1}
    created.check_connectivity(None)
    assert (host.hostname, host.privilege_level) == ("CORE-SW1", 1)
    messages = [entry.message for entry in created.log.entries[-2:]]
    assert messages == [
        "Hostname of 192.0.2.11 is CORE-SW1 (was SW1)",
        "Privilege level of 192.0.2.11 is 1 (was 15)",
    ]


def test_check_connectivity_keeps_the_values_without_valid_ones(
    created: Project, host: Host, fake_devices: Any
) -> None:
    """A name starting with a digit and a level of 16 aren't valid: the stored values stay."""
    created.add_host(host)
    host.hostname = "SW1"
    host.privilege_level = 15
    fake_devices.hostnames = {"192.0.2.11": "1SW"}
    fake_devices.privilege_levels = {"192.0.2.11": 16}
    created.check_connectivity(None)
    assert (host.hostname, host.privilege_level) == ("SW1", 15)
    assert created.connectivity == {"192.0.2.11": None}


def test_check_connectivity_without_output_keeps_the_values(created: Project, host: Host, fake_devices: Any) -> None:
    """Output without the lines (e.g. show privilege refused at level 0): unknown, so the stored values stay."""
    created.add_host(host)
    host.hostname = "SW1"
    host.privilege_level = 15
    created.check_connectivity(None)
    assert (host.hostname, host.privilege_level) == ("SW1", 15)


def test_check_connectivity_failed_command_is_not_ok(created: Project, host: Host, fake_devices: Any) -> None:
    """Logged in, but show version timed out: the host isn't OK, with the reason and a WARNING."""
    created.add_host(host)
    fake_devices.failing_commands = {"192.0.2.11"}
    created.check_connectivity(None)
    assert created.connectivity["192.0.2.11"] is not None
    assert created.log.entries[-1].level == LogLevel.WARNING


def test_check_connectivity_failed_save_keeps_the_new_values(
    created: Project, host: Host, fake_devices: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """hosts.enc can't be written: the error goes up, and the values just read stay in memory."""
    created.add_host(host)
    host.hostname = "SW1"
    fake_devices.hostnames = {"192.0.2.11": "CORE-SW1"}
    fake_devices.privilege_levels = {"192.0.2.11": 15}

    def failing_save() -> None:
        raise PermissionError("read-only")

    monkeypatch.setattr(created, "save_hosts", failing_save)
    with pytest.raises(PermissionError):
        created.check_connectivity(None)
    assert (host.hostname, host.privilege_level) == ("CORE-SW1", 15)


def test_remove_host_takes_it_out_of_connectivity(created: Project, host: Host) -> None:
    """A removed host isn't counted as connected or not any more."""
    created.add_host(host)
    created.add_host(Host("192.0.2.12", "auditor", "fake-login"))
    created.connectivity = {"192.0.2.11": None, "192.0.2.12": "timed out"}
    created.remove_host("192.0.2.12")
    assert created.connectivity == {"192.0.2.11": None}


def test_run_scan_collects_from_every_host_and_saves_it(
    created: Project, host: Host, fake_devices: Any
) -> None:
    """Each host's output is in the scan, the scan is saved and kept, and its summary is logged."""
    second = Host("192.0.2.12", "auditor", "fake-login")
    created.add_host(host)
    created.add_host(second)
    created.connectivity = {"192.0.2.11": None, "192.0.2.12": None}
    scan = StaticScan()
    created.run_scan(scan)
    # Built from the topic tuples, so a new command or topic doesn't mean editing this test.
    expected = {}
    for ip in ("192.0.2.11", "192.0.2.12"):
        expected[ip] = {}
        for topic in STATIC_SCAN_TOPICS:
            for command in topic:
                expected[ip][command] = f"output of {command} on {ip}"
    assert scan.outputs == expected
    assert scan.errors == {}
    assert created.scans == [scan]
    assert scan.path is not None and scan.path.is_file()
    assert created.log.entries[-1].message.startswith("StaticScan: 2 hosts, 0 could not connect, 0 commands failed")


def test_run_scan_returns_the_scan_it_was_given(created: Project, host: Host, fake_devices: Any) -> None:
    """The caller's scan is filled in place: the same object comes back, not a copy."""
    created.add_host(host)
    created.connectivity = {"192.0.2.11": None}
    scan = StaticScan()
    assert created.run_scan(scan) is scan


def test_run_scan_works_for_any_kind_of_scan(created: Project, host: Host, fake_devices: Any) -> None:
    """A base Scan collects nothing, but it is still run, saved and logged like any other scan."""
    created.add_host(host)
    created.connectivity = {"192.0.2.11": None}
    scan = Scan()
    created.run_scan(scan)
    assert scan.errors == {}
    assert created.scans == [scan]
    assert scan.path is not None and scan.path.is_file()
    assert created.log.entries[-1].message == f"Scan, saved as {scan.path.name}"


def test_run_scan_records_a_host_it_cant_connect_to_and_goes_on(
    created: Project, host: Host, fake_devices: Any
) -> None:
    """The failed host goes in errors with a WARNING, and the next host is still scanned."""
    second = Host("192.0.2.12", "auditor", "fake-login")
    created.add_host(host)
    created.add_host(second)
    created.connectivity = {"192.0.2.11": None, "192.0.2.12": None}  # it was up at the check, down at the scan
    fake_devices.failing = {"192.0.2.11"}
    scan = StaticScan()
    created.run_scan(scan)
    assert scan.errors == {"192.0.2.11": "Could not connect to 192.0.2.11: Socket is closed"}
    assert list(scan.outputs) == ["192.0.2.12"]
    warnings = [entry for entry in created.log.entries if entry.level == LogLevel.WARNING]
    assert [entry.message for entry in warnings] == ["Could not connect to 192.0.2.11: Socket is closed"]
    assert warnings[0].category == LogCategory.SCAN


def test_run_scan_keeps_a_failed_command_in_outputs(created: Project, host: Host, fake_devices: Any) -> None:
    """A command that times out is stored with COMMAND_FAILED, gets a WARNING, and isn't a connection error."""
    created.add_host(host)
    created.connectivity = {"192.0.2.11": None}
    fake_devices.failing_commands = {"192.0.2.11"}
    scan = StaticScan()
    created.run_scan(scan)
    assert scan.outputs["192.0.2.11"]["show version"].startswith(COMMAND_FAILED)
    assert scan.errors == {}
    warnings = [entry for entry in created.log.entries if entry.level == LogLevel.WARNING]
    assert len(warnings) == 1
    assert warnings[0].message.startswith("Stopped collecting from 192.0.2.11:")


def test_run_scan_never_asks_about_host_keys(created: Project, host: Host, fake_devices: Any) -> None:
    """A device whose key isn't stored is refused, not asked about: that is check_connectivity's job."""
    created.add_host(host)
    fake_devices.keys = {"192.0.2.11": new_key_text()}
    created.connectivity = {"192.0.2.11": None}
    scan = StaticScan()
    created.run_scan(scan)
    assert "192.0.2.11" in scan.errors
    assert host.ssh_host_public_key is None


def test_run_scan_scans_only_the_hosts_that_connected(created: Project, host: Host, fake_devices: Any) -> None:
    """A host that failed the check, or was never checked, isn't scanned."""
    created.add_host(host)
    created.add_host(Host("192.0.2.12", "auditor", "fake-login"))
    created.add_host(Host("192.0.2.13", "auditor", "fake-login"))
    created.connectivity = {"192.0.2.11": None, "192.0.2.12": "timed out"}  # .13 was never checked
    scan = StaticScan()
    created.run_scan(scan)
    assert list(scan.outputs) == ["192.0.2.11"]
    assert scan.errors == {}


SCANNED = datetime(2026, 12, 13, 14, 2, 11)
EXPORTED = datetime(2026, 12, 13, 15, 30, 0)


class FixedDatetime(datetime):
    """datetime whose now() is always EXPORTED, so an exported file's name is known in advance."""

    @classmethod
    def now(cls, tz: Any = None) -> datetime:
        """EXPORTED instead of the clock."""
        return EXPORTED


@pytest.fixture
def export_folder(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    """An empty folder to export to, with datetime.now() in project.py fixed at EXPORTED."""
    monkeypatch.setattr(project_module, "datetime", FixedDatetime)
    folder = tmp_path / "out"
    folder.mkdir()
    return folder


@pytest.mark.parametrize("kind", ["txt", "csv"])
def test_export_report_writes_a_new_file_and_logs_it(
    created: Project, no_advisory_data: None, export_folder: Path, kind: str
) -> None:
    """The file is in the chosen folder, named after the project folder, the scan and the export, and logged as
    SECURITY."""
    scan = StaticScan(performed_at=SCANNED, outputs={"192.0.2.11": {}})
    path = created.export_report(scan, export_folder, kind, False)
    assert path == export_folder / f"bank_2026-12-13_14-02-11_report_exported-2026-12-13_15-30-00.{kind}"
    assert path.is_file()
    last = created.log.entries[-1]
    assert (last.level, last.category) == (LogLevel.SECURITY, LogCategory.PROJECT)
    assert last.message == f"Exported an unencrypted {kind} report to {path}"


def test_exported_text_report_holds_the_findings_and_hostnames(
    created: Project, host: Host, no_advisory_data: None, export_folder: Path
) -> None:
    """The scan is checked before writing: the report has its finding, the project's hostname and export time."""
    host.hostname = "SW1"
    created.add_host(host)
    outputs = {"192.0.2.11": {"show version": "Configuration register is 0x2142"}}
    scan = StaticScan(performed_at=SCANNED, outputs=outputs)
    text = created.export_report(scan, export_folder, "txt", False).read_text(encoding="utf-8")
    assert "Project:  bank\n" in text
    assert "Exported: 2026-12-13 15:30:00\n" in text
    assert "192.0.2.11 SW1  (1 finding)\n" in text
    assert "  [HIGH] config-register\n" in text
    assert "Known vulnerabilities: not checked" in text


def test_exported_csv_keeps_its_line_endings_and_has_a_bom(
    created: Project, no_advisory_data: None, export_folder: Path
) -> None:
    """Read as bytes: it starts with the UTF-8 BOM, and rows end in \\r\\n, not \\r\\r\\n."""
    outputs = {"192.0.2.11": {"show version": "Configuration register is 0x2142"}}
    scan = StaticScan(performed_at=SCANNED, outputs=outputs)
    data = created.export_report(scan, export_folder, "csv", True).read_bytes()
    assert data.startswith(b"\xef\xbb\xbfhost_ip,hostname,")
    assert data.count(b"\r\n") == 2  # the header row and the finding row
    assert b"\r\r\n" not in data


def test_export_report_never_overwrites(created: Project, no_advisory_data: None, export_folder: Path) -> None:
    """The same scan exported twice in the same second: FileExistsError, the first file unchanged, one export
    logged."""
    scan = StaticScan(performed_at=SCANNED, outputs={"192.0.2.11": {}})
    path = created.export_report(scan, export_folder, "txt", True)
    first = path.read_bytes()
    with pytest.raises(FileExistsError):
        created.export_report(scan, export_folder, "txt", True)
    assert path.read_bytes() == first
    exports = [entry for entry in created.log.entries if entry.message.startswith("Exported")]
    assert len(exports) == 1


@pytest.mark.parametrize("kind", ["pdf", "TXT", ""])
def test_export_report_refuses_another_kind(
    created: Project, no_advisory_data: None, export_folder: Path, kind: str
) -> None:
    """Only txt and csv: a ValueError, nothing checked, written or logged."""
    entries_before = len(created.log.entries)
    with pytest.raises(ValueError, match="A report is txt or csv"):
        created.export_report(StaticScan(outputs={"192.0.2.11": {}}), export_folder, kind, True)
    assert list(export_folder.iterdir()) == []
    assert len(created.log.entries) == entries_before


def test_export_report_refuses_a_folder_that_does_not_exist(
    created: Project, no_advisory_data: None, tmp_path: Path
) -> None:
    """A ValueError, nothing written or logged."""
    entries_before = len(created.log.entries)
    with pytest.raises(ValueError, match="is not a folder"):
        created.export_report(StaticScan(outputs={"192.0.2.11": {}}), tmp_path / "missing", "txt", True)
    assert not (tmp_path / "missing").exists()
    assert len(created.log.entries) == entries_before
