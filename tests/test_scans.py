"""Tests for netaudit/scans/scans.py."""

import json
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path

import pytest

import netaudit.scans.scans
from netaudit.advisories import Advisory
from netaudit.connection import READ_COMMANDS, CommandFailed
from netaudit.enc_handler import EncHandler
from netaudit.findings import Finding, Severity
from netaudit.host import Host
from netaudit.scans.scans import COMMAND_FAILED, DEVICE_INFO_COMMANDS, INTERFACES_COMMANDS, NEIGHBORS_COMMANDS, SCAN_TYPES, Scan, StaticScan


@pytest.fixture(autouse=True)
def advisory_folder(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Every test here: check() loads the advisory index from an empty temporary folder, never the real
    ~/.netaudit. A test that wants advisory data writes an index.json into the folder it gets."""
    folder = tmp_path / "advisories"
    folder.mkdir()
    monkeypatch.setattr(netaudit.scans.scans, "ADVISORIES_FOLDER", folder)
    return folder


@dataclass
class FakeScan(Scan):
    """A minimal subclass, standing in for a real scan."""

    host_ip: str
    vlans: list[int]


def test_scan_types_match_their_class_names() -> None:
    """write saves the class name, so that must be the key to load it with."""
    for name, scan_class in SCAN_TYPES.items():
        assert name == scan_class.__name__
        assert issubclass(scan_class, Scan)


def test_base_scan_is_a_known_type() -> None:
    """A plain Scan can be loaded."""
    assert SCAN_TYPES["Scan"] is Scan


def test_scan_stores_when_it_was_performed() -> None:
    """The time is taken when the scan is created."""
    before = datetime.now()
    scan = Scan()
    assert before <= scan.performed_at <= datetime.now()


def test_write_includes_subclass_data(tmp_path: Path, enc_handler: EncHandler) -> None:
    """The base class writes fields that only the subclass declares."""
    when = datetime(2026, 1, 2, 3, 4, 5, 6)
    path = FakeScan("192.0.2.11", [10, 20], performed_at=when).write(tmp_path, enc_handler)
    assert json.loads(enc_handler.decrypt(path.read_bytes())) == {
        "type": "FakeScan",
        "performed_at": "2026-01-02T03:04:05.000006",
        "errors": {},
        "host_ip": "192.0.2.11",
        "vlans": [10, 20],
    }


def test_write_encrypts_the_file(tmp_path: Path, enc_handler: EncHandler) -> None:
    """Nothing in the scan can be read from the file without the key."""
    path = FakeScan("192.0.2.11", [10], performed_at=datetime(2026, 1, 2)).write(tmp_path, enc_handler)
    content = path.read_bytes()
    assert b"192.0.2.11" not in content
    assert b"FakeScan" not in content


def test_file_name_has_time_and_type(tmp_path: Path, enc_handler: EncHandler) -> None:
    """The name sorts by time and ends in what .gitignore matches."""
    when = datetime(2026, 1, 2, 3, 4, 5, 6)
    path = FakeScan("192.0.2.11", [], performed_at=when).write(tmp_path, enc_handler)
    assert path.name == "2026-01-02_03-04-05-000006_FakeScan.scan.enc"


def test_write_creates_the_scans_folder(tmp_path: Path, enc_handler: EncHandler) -> None:
    """The first scan in a project creates its folder."""
    folder = tmp_path / "scans"
    path = Scan().write(folder, enc_handler)
    assert path.parent == folder
    assert path.is_file()


def test_write_never_overwrites_a_scan(tmp_path: Path, enc_handler: EncHandler) -> None:
    """A scan is a record, so a second write to the same file fails."""
    when = datetime(2026, 1, 2, 3, 4, 5)
    path = FakeScan("192.0.2.11", [10], performed_at=when).write(tmp_path, enc_handler)
    old_content = path.read_bytes()
    with pytest.raises(FileExistsError):
        FakeScan("192.0.2.99", [99], performed_at=when).write(tmp_path, enc_handler)
    assert path.read_bytes() == old_content


def test_write_to_missing_project_raises(tmp_path: Path, enc_handler: EncHandler) -> None:
    """Write creates the scans folder, but not a missing project above it."""
    with pytest.raises(FileNotFoundError):
        Scan().write(tmp_path / "missing" / "scans", enc_handler)


def test_new_scan_has_no_path() -> None:
    """A scan that hasn't been written isn't located anywhere."""
    assert Scan().path is None


def test_write_remembers_the_path(tmp_path: Path, enc_handler: EncHandler) -> None:
    """After writing, the scan knows where it is."""
    scan = Scan()
    path = scan.write(tmp_path, enc_handler)
    assert scan.path == path


def test_scan_with_a_path_can_be_written(tmp_path: Path, enc_handler: EncHandler) -> None:
    """A scan that knows its path can still be written."""
    scan = Scan(path=tmp_path / "earlier.scan.enc")
    assert scan.write(tmp_path, enc_handler).is_file()


def test_base_scan_saves_its_errors(tmp_path: Path, enc_handler: EncHandler) -> None:
    """errors is on every scan, not only StaticScan, and is written to the file."""
    scan = Scan(errors={"192.0.2.12": "Timed out"})
    path = scan.write(tmp_path, enc_handler)
    assert json.loads(enc_handler.decrypt(path.read_bytes()))["errors"] == {"192.0.2.12": "Timed out"}


def test_base_scan_collect_sends_nothing() -> None:
    """A base Scan collects nothing: no command is sent and nothing is stored."""
    connection = FakeConnection("192.0.2.11")
    scan = Scan()
    scan.collect(connection)
    assert connection.sent == []
    assert scan.errors == {} and scan.findings == []


def test_static_scan_is_a_known_type() -> None:
    """A StaticScan can be loaded."""
    assert SCAN_TYPES["StaticScan"] is StaticScan


def test_new_static_scan_has_no_outputs_or_errors() -> None:
    """Nothing is collected yet, and each scan gets its own empty dicts (default_factory)."""
    first, second = StaticScan(), StaticScan()
    assert first.outputs == {} and first.errors == {}
    assert first.outputs is not second.outputs


def test_write_static_scan_saves_outputs_and_errors(tmp_path: Path, enc_handler: EncHandler) -> None:
    """The nested dicts are written as they are."""
    scan = StaticScan(
        performed_at=datetime(2026, 1, 2, 3, 4, 5),
        outputs={"192.0.2.11": {"show version": "Cisco IOS Software"}},
        errors={"192.0.2.12": "Timed out"},
    )
    path = scan.write(tmp_path, enc_handler)
    assert json.loads(enc_handler.decrypt(path.read_bytes())) == {
        "type": "StaticScan",
        "performed_at": "2026-01-02T03:04:05",
        "outputs": {"192.0.2.11": {"show version": "Cisco IOS Software"}},
        "errors": {"192.0.2.12": "Timed out"},
    }


class FakeConnection:
    """Stands in for an open Connection: has a host and returns made-up output."""

    def __init__(self, ip: str) -> None:
        """Make a host with that IP and remember nothing sent yet."""
        self.host = Host(ip, "auditor", "fake-login")
        self.sent: list[str] = []

    def run(self, command: str) -> str:
        """Remember the command and return made-up output."""
        self.sent.append(command)
        return f"output of {command} on {self.host.ip}"


def test_collect_device_info_stores_each_output_under_the_hosts_ip() -> None:
    """Every device info command is run once and its output stored under that host."""
    scan = StaticScan()
    connection = FakeConnection("192.0.2.11")
    scan.collect_device_info(connection)
    assert connection.sent == list(DEVICE_INFO_COMMANDS)
    assert scan.outputs == {
        "192.0.2.11": {command: f"output of {command} on 192.0.2.11" for command in DEVICE_INFO_COMMANDS}
    }


def test_collecting_again_adds_to_the_hosts_outputs() -> None:
    """Output already stored for a host is kept when more is collected."""
    scan = StaticScan(outputs={"192.0.2.11": {"show earlier": "kept"}})
    scan.collect_device_info(FakeConnection("192.0.2.11"))
    assert scan.outputs["192.0.2.11"]["show earlier"] == "kept"
    assert "show version" in scan.outputs["192.0.2.11"]


def test_each_host_gets_its_own_outputs() -> None:
    """Two hosts in one scan don't share or overwrite each other's output."""
    scan = StaticScan()
    scan.collect_device_info(FakeConnection("192.0.2.11"))
    scan.collect_device_info(FakeConnection("192.0.2.12"))
    assert set(scan.outputs) == {"192.0.2.11", "192.0.2.12"}
    assert scan.outputs["192.0.2.12"]["show version"] == "output of show version on 192.0.2.12"


def test_every_device_info_command_is_an_allowed_read_command() -> None:
    """A command missing from READ_COMMANDS would only fail against a real device, so catch it here."""
    assert set(DEVICE_INFO_COMMANDS) <= READ_COMMANDS


def test_collect_interfaces_stores_each_output_under_the_hosts_ip() -> None:
    """Every interfaces command is run once and its output stored next to what the host already has."""
    scan = StaticScan(outputs={"192.0.2.11": {"show version": "kept"}})
    connection = FakeConnection("192.0.2.11")
    scan.collect_interfaces(connection)
    assert connection.sent == list(INTERFACES_COMMANDS)
    assert scan.outputs["192.0.2.11"]["show version"] == "kept"
    for command in INTERFACES_COMMANDS:
        assert scan.outputs["192.0.2.11"][command] == f"output of {command} on 192.0.2.11"


def test_every_interfaces_command_is_an_allowed_read_command() -> None:
    """A command missing from READ_COMMANDS would only fail against a real device, so catch it here."""
    assert set(INTERFACES_COMMANDS) <= READ_COMMANDS


def test_collect_neighbors_stores_each_output_under_the_hosts_ip() -> None:
    """Every neighbors command is run once and its output stored next to what the host already has."""
    scan = StaticScan(outputs={"192.0.2.11": {"show version": "kept"}})
    connection = FakeConnection("192.0.2.11")
    scan.collect_neighbors(connection)
    assert connection.sent == list(NEIGHBORS_COMMANDS)
    assert scan.outputs["192.0.2.11"]["show version"] == "kept"
    for command in NEIGHBORS_COMMANDS:
        assert scan.outputs["192.0.2.11"][command] == f"output of {command} on 192.0.2.11"


def test_every_neighbors_command_is_an_allowed_read_command() -> None:
    """A command missing from READ_COMMANDS would only fail against a real device, so catch it here."""
    assert set(NEIGHBORS_COMMANDS) <= READ_COMMANDS


def test_collect_running_config_stores_it_under_the_hosts_ip() -> None:
    """show running-config is sent once, and its output stored next to what the host already has."""
    scan = StaticScan(outputs={"192.0.2.11": {"show version": "kept"}})
    connection = FakeConnection("192.0.2.11")
    scan.collect_running_config(connection)
    assert connection.sent == ["show running-config"]
    assert scan.outputs["192.0.2.11"] == {
        "show version": "kept",
        "show running-config": "output of show running-config on 192.0.2.11",
    }


def test_show_running_config_is_an_allowed_read_command() -> None:
    """Without it in READ_COMMANDS, run() would refuse it, and only against a real device."""
    assert "show running-config" in READ_COMMANDS


class FailingConnection(FakeConnection):
    """A connection whose run raises the given error on one command, like a device that stops answering."""

    def __init__(self, ip: str, failing_command: str, error: Exception) -> None:
        """Remember which command fails and with what."""
        super().__init__(ip)
        self.failing_command = failing_command
        self.error = error

    def run(self, command: str) -> str:
        """Fail on the failing command, else answer like FakeConnection."""
        if command == self.failing_command:
            self.sent.append(command)
            raise self.error
        return super().run(command)


def test_a_failed_command_is_stored_with_the_prefix_and_raised_again() -> None:
    """The failure is kept in outputs under that command, and the caller still gets CommandFailed."""
    scan = StaticScan()
    error = CommandFailed("'show version' on 192.0.2.11 failed: no prompt")
    with pytest.raises(CommandFailed) as caught:
        scan._collect(FailingConnection("192.0.2.11", "show version", error), ("show version",))
    assert caught.value is error  # the same exception, not a new one
    assert scan.outputs["192.0.2.11"]["show version"] == f"{COMMAND_FAILED}{error}"


def test_commands_before_the_failure_keep_their_output_and_none_after_are_sent() -> None:
    """Earlier output is kept, and the host stops at the failed command."""
    scan = StaticScan()
    connection = FailingConnection("192.0.2.11", "show second", CommandFailed("timed out"))
    with pytest.raises(CommandFailed):
        scan._collect(connection, ("show first", "show second", "show third"))
    assert connection.sent == ["show first", "show second"]
    assert scan.outputs["192.0.2.11"] == {
        "show first": "output of show first on 192.0.2.11",
        "show second": f"{COMMAND_FAILED}timed out",
    }


def test_an_error_that_isnt_command_failed_stores_nothing() -> None:
    """A ValueError (command not allowed) is a bug, not a device failure: it isn't caught or stored."""
    scan = StaticScan()
    connection = FailingConnection("192.0.2.11", "show version", ValueError("not an allowed read command"))
    with pytest.raises(ValueError):
        scan._collect(connection, ("show version",))
    assert scan.outputs == {"192.0.2.11": {}}


def test_collect_runs_every_topic() -> None:
    """collect gathers what each collect_* method would, in one call per host."""
    scan = StaticScan()
    connection = FakeConnection("192.0.2.11")
    scan.collect(connection)
    assert connection.sent == (
        list(DEVICE_INFO_COMMANDS) + list(INTERFACES_COMMANDS) + list(NEIGHBORS_COMMANDS) + ["show running-config"]
    )


def test_collect_stops_at_a_failed_command() -> None:
    """A CommandFailed from any topic comes out of collect, so the host loop can move on."""
    scan = StaticScan()
    with pytest.raises(CommandFailed):
        scan.collect(FailingConnection("192.0.2.11", "show version", CommandFailed("timed out")))
    assert scan.outputs["192.0.2.11"]["show version"] == f"{COMMAND_FAILED}timed out"


def test_base_summary_is_the_type_name() -> None:
    """A scan with nothing more to tell names its type."""
    assert Scan().summary() == "Scan"


def finding_with(severity: Severity) -> Finding:
    """A finding with the given severity; the other fields don't matter for counting."""
    return Finding(rule="test-rule", host_ip="192.0.2.11", severity=severity, problem="problem", fix="fix")


def test_base_scan_check_finds_nothing() -> None:
    """A base Scan holds no data, so check leaves it without findings (and clears old ones)."""
    scan = Scan(findings=[finding_with(Severity.HIGH)])
    scan.check()
    assert scan.findings == []


def test_findings_summary_without_findings() -> None:
    """No findings says so."""
    assert Scan().findings_summary() == "no findings"


def test_findings_summary_one_finding_is_singular() -> None:
    """One finding is "1 finding", not "1 findings"."""
    assert Scan(findings=[finding_with(Severity.LOW)]).findings_summary() == "1 finding: 1 LOW"


def test_findings_summary_counts_per_severity_worst_first() -> None:
    """Each severity that occurs is counted, HIGH first, and severities with no findings are left out."""
    scan = Scan(
        findings=[
            finding_with(Severity.MEDIUM),
            finding_with(Severity.HIGH),
            finding_with(Severity.MEDIUM),
            finding_with(Severity.INFO),
        ]
    )
    assert scan.findings_summary() == "4 findings: 1 HIGH, 2 MEDIUM, 1 INFO"


def test_base_scan_host_ips_are_its_errors() -> None:
    """A base Scan holds no data, so its hosts are the ones it couldn't connect to."""
    assert Scan(errors={"192.0.2.12": "Timed out"}).get_host_ips() == {"192.0.2.12"}


def test_static_scan_host_ips_include_outputs_and_errors_once() -> None:
    """A host with outputs, one with an error, and one in both: each IP once."""
    scan = StaticScan(
        outputs={"192.0.2.11": {}, "192.0.2.13": {}},
        errors={"192.0.2.12": "Timed out", "192.0.2.13": "Timed out"},
    )
    assert scan.get_host_ips() == {"192.0.2.11", "192.0.2.12", "192.0.2.13"}


def test_new_scan_has_no_host_ips() -> None:
    """Nothing collected or tried: an empty set (set(), as {} would be an empty dict)."""
    assert StaticScan().get_host_ips() == set()


def test_static_scan_summary_counts_hosts_and_failures() -> None:
    """Hosts in outputs or errors count once each, plus connections and commands that failed."""
    scan = StaticScan(
        outputs={
            "192.0.2.11": {"show version": "Cisco IOS Software"},
            "192.0.2.13": {"show version": f"{COMMAND_FAILED}timed out"},
        },
        errors={"192.0.2.12": "Timed out"},
    )
    assert scan.summary() == "StaticScan: 3 hosts, 1 could not connect, 1 commands failed"


def test_empty_static_scan_summary() -> None:
    """A scan that collected nothing says so."""
    assert StaticScan().summary() == "StaticScan: 0 hosts, 0 could not connect, 0 commands failed"


def test_check_finds_the_problems_in_every_hosts_output() -> None:
    """Each host's output is checked, and the findings name the host."""
    scan = StaticScan(
        outputs={
            "192.0.2.11": {"show version": "Configuration register is 0x2142"},
            "192.0.2.12": {"show version": "Configuration register is 0x2102"},
        }
    )
    scan.check()
    assert [(finding.host_ip, finding.rule) for finding in scan.findings] == [("192.0.2.11", "config-register")]


def test_check_one_host_checks_only_that_host() -> None:
    """With host_ip, only that host's output is checked, though the other host has the same problem."""
    scan = StaticScan(
        outputs={
            "192.0.2.11": {"show version": "Configuration register is 0x2142"},
            "192.0.2.12": {"show version": "Configuration register is 0x2142"},
        }
    )
    scan.check("192.0.2.11")
    assert [finding.host_ip for finding in scan.findings] == ["192.0.2.11"]


def test_base_scan_check_one_host_finds_nothing() -> None:
    """A base Scan has no data for any host, with or without host_ip."""
    scan = Scan(errors={"192.0.2.11": "Timed out"})
    scan.check("192.0.2.11")
    assert scan.findings == []


def test_check_skips_a_failed_command() -> None:
    """COMMAND_FAILED text is ours, not the device's: it is never parsed."""
    scan = StaticScan(outputs={"192.0.2.11": {"show version": f"{COMMAND_FAILED}Configuration register is 0x2142"}})
    scan.check()
    assert scan.findings == []


def test_check_with_nothing_collected_finds_nothing() -> None:
    """No outputs (nothing collected, or every host failed) means no findings, not an error."""
    scan = StaticScan(errors={"192.0.2.11": "Timed out"})
    scan.check()
    assert scan.findings == []


def test_check_twice_doesnt_double_the_findings() -> None:
    """check replaces the findings, it doesn't add to them."""
    scan = StaticScan(outputs={"192.0.2.11": {"show version": "Configuration register is 0x2142"}})
    scan.check()
    scan.check()
    assert len(scan.findings) == 1


def test_write_leaves_the_findings_out(tmp_path: Path, enc_handler: EncHandler) -> None:
    """Findings are worked out again from the outputs, so the file only holds the raw output."""
    scan = StaticScan(outputs={"192.0.2.11": {"show version": "Configuration register is 0x2142"}})
    scan.check()
    path = scan.write(tmp_path, enc_handler)
    assert "findings" not in json.loads(enc_handler.decrypt(path.read_bytes()))


def test_check_loads_the_advisory_index_and_checks_every_host(advisory_folder: Path) -> None:
    """With an index.json in the advisories folder, check finds the known vulnerability on every host."""
    advisory = Advisory(
        id="cisco-sa-test-ABCD1234",
        title="Test Vulnerability",
        url="https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-test-ABCD1234",
        cves=["CVE-2026-20004"],
        cvss=7.4,
        severity="HIGH",
        affected={"IOS": ["15.2(7)E3"]},
        conditions=None,
    )
    index = {"built": "2026-12-02T15:30:00", "advisories": [asdict(advisory)]}  # as build_index writes it
    (advisory_folder / "index.json").write_text(json.dumps(index), encoding="utf-8")
    output = "Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M), Version 15.2(7)E3, RELEASE"
    scan = StaticScan(outputs={"192.0.2.11": {"show version": output}, "192.0.2.12": {"show version": output}})
    scan.check()
    assert [(finding.host_ip, finding.rule) for finding in scan.findings] == [
        ("192.0.2.11", "known-vulnerability"),
        ("192.0.2.12", "known-vulnerability"),
    ]


def test_check_without_advisory_data_skips_only_the_vulnerability_rule() -> None:
    """No index.json (the empty folder from the advisory_folder fixture): the other rules still run."""
    output = "Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M), Version 15.2(7)E3, RELEASE\nConfiguration register is 0x2142"
    scan = StaticScan(outputs={"192.0.2.11": {"show version": output}})
    scan.check()
    assert [finding.rule for finding in scan.findings] == ["config-register"]
