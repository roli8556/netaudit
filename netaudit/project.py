"""Project handling, including creation, loading and deletion."""

import json
from enum import Enum
from dataclasses import asdict, dataclass, field
from pathlib import Path
from datetime import datetime

from netaudit.connection import CommandFailed, ConfirmHostKey, ConnectFailed, Connection
from netaudit.enc_handler import EncHandler
from netaudit.host import Host, is_valid_host_public_key
from netaudit.log import LogCategory, LogEntry, LogLevel, ProjectLog
from netaudit.parsers import ParseShowPrivilege, ParseShowVersion
from netaudit.report import report_csv, report_text
from netaudit.scans.scans import SCAN_TYPES, Scan


# The folders every project has. Create makes them, load warns about missing ones.
PROJECT_FOLDERS = ("logs", "configs", "scans")

# The salt and Argon2 settings of a project, in plain JSON: needed to make the key, so it can't be encrypted itself.
SALT_FILE = "project.salt"


class ProjectIssue(Enum):
    """A kind of problem a loaded project can have. The menu decides what to do about each one."""

    MISSING_FOLDER = "MISSING_FOLDER"  # details: the names of the missing folders, not logs (load recreates it)


def current_timestamp() -> str:
    """Return the current local time as text."""
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


@dataclass
class ProjectConfig:
    """A project configuration file, which is a JSON file containing the project name and other settings."""
    name: str
    ssh_port: int = 22
    ssh_timeout: int = 10
    # True: when SSH meets a device whose public key isn't stored yet, trust it without asking the user.
    # A key that changed since it was stored is always refused, whatever this says (could be a MITM).
    accept_unknown_host_keys: bool = False
    created_time: str = field(default_factory=current_timestamp)

    def __post_init__(self) -> None:
        """Check the settings. Raises ValueError if one is invalid."""
        # Type checks come first, and type() is not int also rejects True and False (see Host).
        if not isinstance(self.name, str) or not self.name.strip():
            raise ValueError("Project name cannot be empty")
        if len(self.name) > 64 or not self.name.isprintable():
            raise ValueError(f"Project name must be at most 64 printable characters, got {self.name!r}")
        if type(self.ssh_port) is not int or not 1 <= self.ssh_port <= 65535:
            raise ValueError(f"SSH port must be a whole number from 1 to 65535, got {self.ssh_port!r}")
        if type(self.ssh_timeout) is not int or not 1 <= self.ssh_timeout <= 300:
            raise ValueError(f"SSH timeout must be a whole number of seconds from 1 to 300, got {self.ssh_timeout!r}")
        # type() is not bool, so "yes" or 1 in a config.enc is refused instead of being taken as true
        if type(self.accept_unknown_host_keys) is not bool:
            raise ValueError(f"Accept unknown host keys must be True or False, got {self.accept_unknown_host_keys!r}")
        if not isinstance(self.created_time, str):
            raise ValueError(f"Created time must be text, got {self.created_time!r}")
        try:
            datetime.strptime(self.created_time, "%Y-%m-%d %H:%M:%S")
        except ValueError as error:
            raise ValueError(f"Created time must look like 2026-01-02 03:04:05, got {self.created_time!r}") from error

    def save(self, path: Path, enc_handler: EncHandler) -> None:
        """Save or create a new project configuration file: JSON, encrypted with enc_handler."""
        text = json.dumps(asdict(self), indent=4)
        token = enc_handler.encrypt(text.encode("utf-8"))
        temp_path = path.with_name(path.name + ".tmp")
        temp_path.write_bytes(token)
        temp_path.replace(path)

    @staticmethod
    def load(path: Path, enc_handler: EncHandler) -> "ProjectConfig":
        """Load a project configuration file, decrypted with enc_handler.

        Raises ValueError naming the file if it is damaged, and FileNotFoundError if it is missing.
        This is the first file a load decrypts, so if it can't be decrypted, the password is most likely wrong:
        then the ValueError says "Wrong password, or the file is damaged"."""
        token = path.read_bytes()
        decrypted_text = enc_handler.decrypt(token)  # outside the try: a wrong password isn't a damaged file
        try:
            data = json.loads(decrypted_text)  # json.loads also takes bytes
            return ProjectConfig(**data)
        except (ValueError, KeyError, TypeError) as error:  # JSONDecodeError is a ValueError
            raise ValueError(f"{path} is damaged: {error}") from error



@dataclass
class Project:
    """A project is for a single network, and controls most of the netaudit functionality. 
    It is a directory containing multiple files, including a configuration file for the project,
    logs, device configs, and other data."""

    path: Path
    config: ProjectConfig
    enc_handler: EncHandler
    hosts: list[Host] = field(default_factory=list)
    scans: list[Scan] = field(default_factory=list)
    log: ProjectLog = field(init=False)  # made from path in __post_init__, not given by the caller
    issues: dict[ProjectIssue, list[str]] = field(default_factory=dict)  # found by load, cleared when fixed
    # IP -> None if logging in worked, else why not. Filled by check_connectivity, in memory only, never saved.
    connectivity: dict[str, str | None] = field(default_factory=dict)

    def __post_init__(self) -> None:
        """Attach the project's log. This doesn't touch the disk."""
        self.log = ProjectLog(self.path / "logs" / "project.log")

    def save_hosts(self) -> None:
        """Save the hosts, including their passwords, to an encrypted JSON file in the project directory."""
        hosts_path = self.path / "hosts.enc"
        text = json.dumps([asdict(host) for host in self.hosts], indent=4)
        token = self.enc_handler.encrypt(text.encode("utf-8"))
        temp_path = hosts_path.with_name(hosts_path.name + ".tmp")
        temp_path.write_bytes(token)
        temp_path.replace(hosts_path)

    def load_hosts(self) -> None:
        """Load the hosts from an encrypted JSON file in the project directory.

        Raises ValueError naming the file if it is damaged, and then self.hosts is unchanged."""
        hosts_path = self.path / "hosts.enc"
        if hosts_path.exists():
            token = hosts_path.read_bytes()
            try:
                # Inside the try: config.enc was decrypted first, so the password is right and this file is damaged.
                data = json.loads(self.enc_handler.decrypt(token))
                if not isinstance(data, list):
                    raise ValueError("it does not contain a list of hosts")
                hosts = [Host(**host_data) for host_data in data]
                ips = [host.ip for host in hosts]
                if len(ips) != len(set(ips)):  # a set keeps each IP once, so it is shorter if one repeats
                    raise ValueError("it contains the same IP address more than once")
            except (ValueError, KeyError, TypeError) as error:
                raise ValueError(f"{hosts_path} is damaged: {error}") from error
            self.hosts = hosts
        else:
            self.hosts = []

    def add_host(self, host: Host) -> None:
        """Add a host and save the hosts. Raises ValueError if a host with the same IP exists.

        If saving fails, the host is taken out again, so memory and file still match."""
        for existing in self.hosts:
            if existing.ip == host.ip:
                raise ValueError(f"A host with IP {host.ip} already exists")
        self.hosts.append(host)
        try:
            self.save_hosts()
        except OSError:
            self.hosts.remove(host)
            raise
        self.log.write(LogEntry(f"Added host {host.ip}", LogCategory.HOST), self.enc_handler)

    def remove_host(self, ip: str) -> Host:
        """Remove the host with this IP, save the hosts, and return the removed host.

        Raises ValueError if no host has this IP. If saving fails, the host is put back where it was."""
        for index, host in enumerate(self.hosts):
            if host.ip == ip:
                break
        else:
            raise ValueError(f"No host with IP {ip!r}")
        self.hosts.pop(index)
        try:
            self.save_hosts()
        except OSError:
            self.hosts.insert(index, host)
            raise
        self.log.write(LogEntry(f"Removed host {ip}", LogCategory.HOST), self.enc_handler)
        self.connectivity.pop(ip, None)  # a removed host isn't connected or not any more
        return host

    def set_host_key(self, ip: str, key: str) -> None:
        """Store the SSH host public key of a device trusted at its first connection, and save the hosts.

        Raises ValueError if no host has this IP, if the host already has a stored key, or if key isn't a
        valid "type base64" key. A stored key is never replaced here: a changed key may be a man-in-the-middle.
        If saving fails, the key is taken off again, so memory and file still match."""
        for host in self.hosts:
            if host.ip == ip:
                break
        else:
            raise ValueError(f"No host with IP {ip!r}")
        if host.ssh_host_public_key is not None:
            raise ValueError(f"Host {ip} already has a stored host key, and it is never replaced")
        if not is_valid_host_public_key(key):  # assigning a field doesn't run Host.__post_init__, so check here
            raise ValueError(f"Invalid SSH host public key for {ip}")
        host.ssh_host_public_key = key
        try:
            self.save_hosts()
        except OSError:
            host.ssh_host_public_key = None
            raise
        key_type = key.split(" ")[0]  # e.g. "ssh-ed25519"
        self.log.write(
            LogEntry(f"Stored SSH host key of {ip} ({key_type})", LogCategory.HOST, LogLevel.SECURITY),
            self.enc_handler,
        )

    def check_connectivity(self, confirm_host_key: ConfirmHostKey | None) -> None:
        """Log in to every host, one at a time, read its hostname and privilege level, and close again.

        self.connectivity then holds each host's IP with None if logging in and both commands worked, else
        why it failed.

        confirm_host_key is asked about devices seen for the first time (None: nobody to ask). A key trusted
        on the way is stored with set_host_key, only if the login worked. A host that fails gets a WARNING
        in the log with the reason.

        The hostname comes from show version, the level from show privilege. A new or changed value is
        logged (with the old one) and set on the Host. A device that gives no valid value keeps the one
        stored before. If anything changed, the hosts are saved once after all hosts. If that save fails,
        the OSError goes up and the new values stay in memory (decided by me): they are facts just read
        from the device, so putting the old ones back would only bring back stale data."""
        self.connectivity = {}  # start fresh: only the hosts there are now
        device_info_changed = False  # True once any host's hostname or level changed: then save the hosts
        for host in self.hosts:
            try:
                with Connection(
                    host,
                    self.config.ssh_port,
                    self.config.ssh_timeout,
                    self.config.accept_unknown_host_keys,
                    confirm_host_key,
                ) as connection:  # logging in is the test
                    if connection.new_host_public_key is not None:
                        self.set_host_key(host.ip, connection.new_host_public_key)
                    # Both parsers keep only a valid value (device text), else None: then the stored one stays.
                    # Each change is logged before it is set, while the Host still holds the old value.
                    hostname = ParseShowVersion(connection.run("show version")).hostname
                    if hostname is not None and hostname != host.hostname:
                        was = host.hostname if host.hostname is not None else "not read yet"
                        self.log.write(
                            LogEntry(f"Hostname of {host.ip} is {hostname} (was {was})", LogCategory.HOST),
                            self.enc_handler,
                        )
                        host.hostname = hostname
                        device_info_changed = True
                    level = ParseShowPrivilege(connection.run("show privilege")).level
                    if level is not None and level != host.privilege_level:
                        was = str(host.privilege_level) if host.privilege_level is not None else "not read yet"
                        self.log.write(
                            LogEntry(f"Privilege level of {host.ip} is {level} (was {was})", LogCategory.HOST),
                            self.enc_handler,
                        )
                        host.privilege_level = level
                        device_info_changed = True
                self.connectivity[host.ip] = None
            except ConnectFailed as error:
                self.connectivity[host.ip] = str(error)
                self.log.write(LogEntry(str(error), LogCategory.HOST, LogLevel.WARNING), self.enc_handler)
            except CommandFailed as error:  # logged in, but a command failed: a scan would fail the same way
                self.connectivity[host.ip] = str(error)
                self.log.write(LogEntry(str(error), LogCategory.HOST, LogLevel.WARNING), self.enc_handler)
        if device_info_changed:
            self.save_hosts()  # once for all hosts

    def run_scan(self, scan: Scan) -> Scan:
        """Run scan.collect on each host that logged in at the last check_connectivity, save the scan, and return it.

        Any kind of scan: the caller makes it, e.g. run_scan(StaticScan()), and gets the same object back.
        Never asks about host keys (no confirm function): run check_connectivity first, which stores them.
        A host that can't be connected to goes in scan.errors. A failed command stops that host (what is kept
        of it is up to the scan's collect). Both get a WARNING in the log, and the scan goes on to the next host."""
        # Both tests: a host that was never checked isn't in the dict, and that doesn't mean it logged in
        hosts = [host for host in self.hosts if host.ip in self.connectivity and self.connectivity[host.ip] is None]
        for host in hosts:
            try:
                with Connection(
                    host,
                    self.config.ssh_port,
                    self.config.ssh_timeout,
                    self.config.accept_unknown_host_keys,
                    None,  # nobody is asked during a scan
                ) as connection:
                    scan.collect(connection)
            except ConnectFailed as error:  # only from __enter__: the block never ran
                scan.errors[host.ip] = str(error)
                self.log.write(LogEntry(str(error), LogCategory.SCAN, LogLevel.WARNING), self.enc_handler)
            except CommandFailed as error:  # only from collect: already stored in outputs
                self.log.write(
                    LogEntry(f"Stopped collecting from {host.ip}: {error}", LogCategory.SCAN, LogLevel.WARNING),
                    self.enc_handler,
                )
        self.add_scan(scan)
        return scan

    def load_scans(self) -> None:
        """Load the scans (encrypted JSON files) from the scans directory in the project directory.

        Raises ValueError naming the file if one is damaged, and then self.scans is unchanged."""
        scans_path = self.path / "scans"
        scans = []
        # sorted by file name means oldest first, as the name starts with the time
        for scan_file in sorted(scans_path.glob("*.scan.enc")):
            token = scan_file.read_bytes()
            try:
                data = json.loads(self.enc_handler.decrypt(token))  # inside the try, as in load_hosts
                if not isinstance(data, dict):
                    raise ValueError("it does not contain a scan")
                scan_type = data.pop("type")
                performed_at = datetime.fromisoformat(data.pop("performed_at"))
                data["path"] = scan_file  # never trust a path from inside the file
                if scan_type not in SCAN_TYPES:
                    raise ValueError(f"unknown scan type {scan_type!r}")
                scan_class = SCAN_TYPES[scan_type]
                scans.append(scan_class(performed_at=performed_at, **data))
            except (ValueError, KeyError, TypeError) as error:
                raise ValueError(f"{scan_file} is damaged: {error}") from error
        self.scans = scans

    def add_scan(self, scan: Scan) -> Path:
        """Write the scan to scans/, keep it in self.scans, log a summary, and return the file's path.

        If writing fails (OSError), the scan isn't kept and nothing is logged."""
        path = scan.write(self.path / "scans", self.enc_handler)
        self.scans.append(scan)
        self.log.write(LogEntry(f"{scan.summary()}, saved as {path.name}", LogCategory.SCAN), self.enc_handler)
        return path

    def check_scan(self, scan: Scan, host_ip: str | None = None) -> None:
        """Work out the scan's findings (scan.check) for host_ip, or (None) every host, and log how many there are,
        per severity.

        Any kind of scan, new or loaded. A scan that was never written has no file name, so the log names its type.
        Raises ValueError if host_ip isn't in the scan, and OSError or ValueError from check() if index.json can't
        be read; then nothing is logged."""
        # Without this, an IP the scan doesn't cover would be logged as "no findings", as if that host were clean
        if host_ip is not None and host_ip not in scan.get_host_ips():
            raise ValueError(f"The scan has no data for {host_ip}")
        scan.check(host_ip)
        if scan.path is None:
            name = f"a {type(scan).__name__}"
        else:
            name = scan.path.name
        if host_ip is not None:
            name = f"{name} for {host_ip}"
        self.log.write(LogEntry(f"Checked {name}: {scan.findings_summary()}", LogCategory.CHECK), self.enc_handler)

    def export_report(self, scan: Scan, folder: Path, kind: str, advisories_checked: bool) -> Path:
        """Check the scan for every host, write its report as an UNENCRYPTED file in folder, log it and return the
        file's path. Only on the user's explicit request: the file lists this network's weaknesses in plain text.

        kind is "txt" (report_text) or "csv" (report_csv). advisories_checked says whether advisory data existed
        (the menu knows): the text report then says known vulnerabilities were not checked. The file is named
        <project folder>_<scan time>_report_exported-<export time>.<kind>: the project folder's name was checked
        as a safe folder name when the project was created, the project's own name (any printable text) may hold
        / or :. Never overwrites: FileExistsError if that file exists (two exports of a scan in the same second).
        Raises ValueError for another kind or a folder that isn't a directory, and OSError if writing fails; then
        nothing is logged (the check is logged by check_scan)."""
        if kind != "txt" and kind != "csv":
            raise ValueError(f"A report is txt or csv, not {kind!r}")
        if not folder.is_dir():
            raise ValueError(f"{folder} is not a folder")
        self.check_scan(scan)  # findings aren't saved: worked out again, for every host
        hostnames = {}  # IP -> the name read from the device, None if not read yet
        for host in self.hosts:
            hostnames[host.ip] = host.hostname
        exported_at = datetime.now()  # one time for the file name and the report's header
        if kind == "txt":
            text = report_text(scan, self.config.name, hostnames, exported_at, advisories_checked)
            encoding = "utf-8"
        else:
            text = report_csv(scan, hostnames)
            encoding = "utf-8-sig"  # with a BOM, so Excel reads it as UTF-8 and doesn't garble non-ASCII text
        path = folder / (
            f"{self.path.name}_{scan.performed_at:%Y-%m-%d_%H-%M-%S}"
            f"_report_exported-{exported_at:%Y-%m-%d_%H-%M-%S}.{kind}"
        )
        # x: never overwrite. newline="": write the text's line endings as they are (CSV's \r\n not doubled).
        with path.open("x", encoding=encoding, newline="") as file:
            file.write(text)
        self.log.write(
            LogEntry(f"Exported an unencrypted {kind} report to {path}", LogCategory.PROJECT, LogLevel.SECURITY),
            self.enc_handler,
        )
        return path

    @classmethod
    def create(cls, path: Path, config: ProjectConfig, password: str) -> "Project":
        """Create the project directory, subdirectories, salt file and configuration file, and return the new project.

        The key is made from password, and the password itself is not kept.
        Raises FileExistsError if the directory already exists, and ValueError for an invalid password."""
        path.mkdir(parents=True)
        for folder in PROJECT_FOLDERS:
            (path / folder).mkdir()
        enc_handler = EncHandler.create(path / SALT_FILE, password)
        config.save(path / "config.enc", enc_handler)
        project = cls(path, config, enc_handler)
        project.log.write(LogEntry("Project created", LogCategory.PROJECT), project.enc_handler)
        return project

    @classmethod
    def load(cls, path: Path, password: str) -> "Project":
        """Return the project stored in path, with its configuration and any other data, decrypted with password.

        If any part can't be loaded this raises, and no project is returned. A wrong password is a ValueError
        "Wrong password, or the file is damaged", from config.enc.
        A missing logs folder is created. Every missing folder is logged as a warning,
        and the others are added to project.issues."""
        enc_handler = EncHandler.load(path / SALT_FILE, password)
        config = ProjectConfig.load(path / "config.enc", enc_handler)
        project = cls(path, config, enc_handler)
        project.load_hosts()
        project.load_scans()
        missing = project.missing_folders()
        if "logs" in missing:
            (path / "logs").mkdir()
        project.log.load(project.enc_handler)
        for folder in missing:
            if folder == "logs":
                message = "Folder logs/ was missing and was created"
            else:
                message = f"Folder {folder}/ is missing"
            project.log.write(LogEntry(message, LogCategory.PROJECT, LogLevel.WARNING), project.enc_handler)
        still_missing = [folder for folder in missing if folder != "logs"]
        if still_missing:
            project.issues[ProjectIssue.MISSING_FOLDER] = still_missing
        project.log.write(LogEntry("Project loaded", LogCategory.PROJECT), project.enc_handler)
        # To add: Menu allows for multiple options on how to fix the missing folders
        return project

    def missing_folders(self) -> list[str]:
        """Return the names of the project folders that don't exist, for example ["configs"]."""
        return [folder for folder in PROJECT_FOLDERS if not (self.path / folder).is_dir()]

    def create_missing_folders(self) -> None:
        """Create the project folders that don't exist, log each one, and clear the issue."""
        for folder in self.missing_folders():
            (self.path / folder).mkdir()
            self.log.write(LogEntry(f"Created missing folder {folder}/", LogCategory.PROJECT), self.enc_handler)
        self.issues.pop(ProjectIssue.MISSING_FOLDER, None)  # None: no error if it isn't there
