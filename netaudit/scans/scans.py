"""Scan data structures and serialization."""
# Flow is: Scan with a show command -> Store raw data -> Parse raw data -> Check parsed data against rules -> Store findings

import json
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path

from netaudit.advisories import ADVISORIES_FOLDER, load_index
from netaudit.connection import CommandFailed, Connection
from netaudit.enc_handler import EncHandler
from netaudit.findings import Finding, Severity
from netaudit.rules.run_rules import run_rules

COMMAND_FAILED = "Netaudit Command failed: "  # prefix for a command's output when it failed


@dataclass(kw_only=True)
class Scan:
    """A Base class for all scans"""
    # Subclasses must store host IPs, never Host objects: asdict would write out their passwords
    performed_at: datetime = field(default_factory=datetime.now)
    path: Path | None = None  # where the scan was written, if it was written to disk
    # Host IP -> why connecting to it failed, e.g. {"192.0.2.12": "Timed out"}. Never a password.
    # A command that fails after connecting is a subclass's business (StaticScan stores it in outputs).
    errors: dict[str, str] = field(default_factory=dict)
    # The problems the rules found, filled by check(). Not saved: check() works them out again from the data.
    findings: list[Finding] = field(default_factory=list)

    def write(self, folder: Path, enc_handler: EncHandler) -> Path:
        """Write the scan, encrypted with enc_handler, to a new file in folder and return the file's path."""
        scan_type = type(self).__name__
        data = asdict(self)
        del data["path"]  # where the file is doesn't belong inside the file
        data.pop("findings", None)  # worked out again from the outputs by check(), never saved
        data["type"] = scan_type
        data["performed_at"] = self.performed_at.isoformat()
        text = json.dumps(data, indent=4)
        token = enc_handler.encrypt(text.encode("utf-8"))

        folder.mkdir(exist_ok=True)
        path = folder / f"{self.performed_at:%Y-%m-%d_%H-%M-%S-%f}_{scan_type}.scan.enc"
        with path.open("xb") as file:  # x: never overwrite, b: bytes, as a token is bytes
            file.write(token)
        self.path = path
        return path

    def summary(self) -> str:
        """One line about this scan, for the log. Subclasses tell more."""
        return type(self).__name__

    def get_host_ips(self) -> set[str]:
        """The IPs of every host this scan tried, whether it got data from them or not.

        A base Scan only knows the hosts it couldn't connect to. Subclasses add the hosts they hold data for."""
        return set(self.errors.keys())  # keys() alone is a view of the dict, set() makes it a set like the subclasses

    def collect(self, connection: Connection) -> None:
        """Collect this scan's data from the open connection's host. A base Scan collects nothing.

        Subclasses override this. A failed command raises CommandFailed, which stops the rest for this host."""

    def check(self, host_ip: str | None = None) -> None:
        """Work out the findings from the scan's data, for host_ip only or (None) every host.

        A base Scan holds no data, so it finds nothing. Subclasses with data override this. Each one replaces
        self.findings, so checking twice doesn't double them."""
        self.findings = []

    def findings_summary(self) -> str:
        """How many findings there are per severity, worst first, e.g. "3 findings: 1 HIGH, 2 MEDIUM"."""
        if not self.findings:
            return "no findings"
        parts = []
        for severity in reversed(Severity):  # the enum lists INFO first, so reversed gives HIGH first
            count = 0
            for finding in self.findings:
                if finding.severity is severity:
                    count += 1
            if count > 0:
                parts.append(f"{count} {severity.value}")
        word = "finding" if len(self.findings) == 1 else "findings"
        return f"{len(self.findings)} {word}: " + ", ".join(parts)


# Commands each topic method collects. Every one must also be in READ_COMMANDS, or run() refuses it.
DEVICE_INFO_COMMANDS = ("show version",)  # the comma makes it a tuple of one command
INTERFACES_COMMANDS = ("show interfaces switchport",)
NEIGHBORS_COMMANDS = ("show cdp neighbors detail",)


@dataclass(kw_only=True)
class StaticScan(Scan):
    """A scan of saved device data: show output and configs collected from the hosts, checked afterwards.

    One scan covers many hosts. A host that fails doesn't fail the scan: its error is kept in errors."""
    # Host IP -> command -> the device's raw output, e.g. {"192.0.2.11": {"show version": "Cisco IOS ..."}}
    outputs: dict[str, dict[str, str]] = field(default_factory=dict)
    # errors comes from Scan. A command that fails after connecting is stored in outputs instead, starting with
    # COMMAND_FAILED.

    def get_host_ips(self) -> set[str]:
        """Every host with outputs or an error, once each."""
        return self.outputs.keys() | self.errors.keys()  # | on key views is a union and gives a set: each IP once

    def summary(self) -> str:
        """The scan type, how many hosts it covered, and how many connections and commands failed."""
        hosts = len(self.get_host_ips())
        failed_commands = sum(
            output.startswith(COMMAND_FAILED)  # True counts as 1, False as 0
            for host_outputs in self.outputs.values()
            for output in host_outputs.values()
        )
        return f"StaticScan: {hosts} hosts, {len(self.errors)} could not connect, {failed_commands} commands failed"

    def check(self, host_ip: str | None = None) -> None:
        """Run every rule on the collected output of host_ip, or (None) of every host. Replaces self.findings.

        The advisory index is loaded once here, for all hosts. Without one (never downloaded), known
        vulnerabilities aren't checked. Nothing collected means nothing to check: findings stays empty.
        Raises OSError if index.json can't be read, and ValueError if it is damaged."""
        self.findings = []
        advisories = load_index(ADVISORIES_FOLDER)  # None = no advisory data yet
        now = datetime.now()  # one time for all hosts, so they are judged alike
        for ip, host_outputs in self.outputs.items():
            if host_ip is not None and ip != host_ip:
                continue  # only the host asked for
            # A failed command's output is our COMMAND_FAILED text, not the device's: nothing to check there
            usable = {
                command: output for command, output in host_outputs.items() if not output.startswith(COMMAND_FAILED)
            }
            self.findings.extend(run_rules(ip, usable, advisories, now))

    def collect(self, connection: Connection) -> None:
        """Collect everything with all collect_* methods for one host, storing the outputs under the host's IP.

        A failed command is stored in outputs and raises CommandFailed, which stops the rest for this host."""
        self.collect_device_info(connection)
        self.collect_interfaces(connection)
        self.collect_neighbors(connection)
        self.collect_running_config(connection)

    def collect_device_info(self, connection: Connection) -> None:
        """Collect what the device is (model, IOS version) from the open connection's host."""
        self._collect(connection, DEVICE_INFO_COMMANDS)

    def collect_interfaces(self, connection: Connection) -> None:
        """Collect each interface's settings and state (switchport mode, VLANs) from the open connection's host."""
        self._collect(connection, INTERFACES_COMMANDS)

    def collect_neighbors(self, connection: Connection) -> None:
        """Collect the devices the open connection's host sees on its ports (CDP)."""
        self._collect(connection, NEIGHBORS_COMMANDS)

    def collect_running_config(self, connection: Connection) -> None:
        """Collect the running configuration of the open connection's host. Below privilege 15 the device can
        leave parts out: rules must not report "passed" from it until the privilege level is checked."""
        self._collect(connection, ("show running-config",))  # the comma makes it a tuple of one command

    def _collect(self, connection: Connection, commands: tuple[str, ...]) -> None:
        """Run each command on the open connection and store its output under the host's IP.

        Adds to what is already stored for that host. If a command fails (CommandFailed), COMMAND_FAILED and the
        error are stored as its output, and the error is raised again: the session is closed, so the host is done.
        Other errors (like ValueError for a command not in READ_COMMANDS) are not caught."""
        host_outputs = self.outputs.setdefault(connection.host.ip, {})
        for command in commands:
            try:
                host_outputs[command] = connection.run(command)
            except CommandFailed as error:
                host_outputs[command] = f"{COMMAND_FAILED}{error}"
                raise  # the session is closed: stop collecting from this host


# All scan types that can be loaded. Every new scan class needs a line here.
SCAN_TYPES: dict[str, type[Scan]] = {
    "Scan": Scan,
    "StaticScan": StaticScan,
}
