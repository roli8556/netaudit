"""The text menu: the only part of netaudit that talks to the user."""

from datetime import datetime
import sys
from enum import Enum
from getpass import getpass
from pathlib import Path

from netaudit.advisories import ADVISORIES_FOLDER, check_advisories, load_index, update_advisories
from netaudit.host import Host
from netaudit.log import LogEntry, LogFilter, LogLevel, LogCategory
from netaudit.project import Project, ProjectConfig, ProjectIssue
from netaudit.scans.scans import Scan, StaticScan

# A new project's password must be at least this long. There is no recovery, so it can't be changed later either.
MIN_PASSWORD_LENGTH = 12

# Rows per page in print_as_pages.
PAGE_SIZE = 20

# Print the advisory download progress every this many files (and at the last one).
PROGRESS_EVERY = 100

# Names Windows reserves for devices: a folder can't have them, whatever the case.
WINDOWS_RESERVED_NAMES = {"CON", "PRN", "AUX", "NUL"} | {f"COM{n}" for n in range(1, 10)} | {
    f"LPT{n}" for n in range(1, 10)
}


class Menu:
    """The text menu. The only part of netaudit that uses input(), print() and getpass."""

    def __init__(self) -> None:
        """Start with no project open."""
        self.project: Project | None = None  # the open project, None in the start menu

    def run(self) -> None:
        """Check the advisory data once, then show the start menu until the user exits.

        A failed advisory check is shown as an error and netaudit carries on without it.
        A ValueError or OSError from an action is shown as an error, and the menu is shown again."""
        print()
        try:
            self.advisory_menu()
        except (ValueError, OSError) as error:  # e.g. no internet: the rest of netaudit still works
            print(f"Loading/Downloading advisory data failed: {error}", file=sys.stderr)
        while True:
            try:
                keep_going = self.start_menu()
            except (ValueError, OSError) as error:
                print(f"Error: {error}", file=sys.stderr)
                continue
            if not keep_going:
                print("Bye")
                return

    def start_menu(self) -> bool:
        """Show the start menu once and call the chosen action. Return False when the user wants to exit."""
        print()
        print("Start menu")
        print("  1. Create project")
        print("  2. Load project")
        print("  q. Exit")
        choice = self.ask("Choose: ")
        if choice == "1":
            self.create_project_menu()
        elif choice == "2":
            self.load_project_menu()
        elif choice.lower() == "q":  # Q works too
            return False
        else:
            print("Please type 1, 2 or q.", file=sys.stderr)
        return True

    def create_project_menu(self) -> None:
        """Ask for a new project's details, create it in location/name, and open its project menu.

        Raises ValueError for a bad answer and OSError if the folder can't be created (for example
        because it already exists). run shows the error, and nothing is created."""
        print()
        print("Create project")
        name = self.ask("Project name: ")
        if not is_safe_folder_name(name):
            raise ValueError(
                f"{name!r} can't be a folder name: use letters, digits, spaces, - and _ (and not a name like CON)"
            )
        location = Path(self.ask("Location (an existing folder): ")).expanduser()
        if not location.is_dir():
            raise ValueError(f"{location} is not an existing folder")
        port = self.ask_number("SSH port [22]: ", 22)
        timeout = self.ask_number("SSH timeout in seconds [10]: ", 10)
        answer = input("Trust devices seen for the first time without asking? [y/N]: ").strip().lower()
        if answer not in ("", "y", "n"):
            raise ValueError(f"{answer!r} is not y or n")
        config = ProjectConfig(name, ssh_port=port, ssh_timeout=timeout, accept_unknown_host_keys=(answer == "y"))
        # getpass, not ask: the password isn't shown while typing, and spaces at the ends are kept
        password = getpass(f"Project password (at least {MIN_PASSWORD_LENGTH} characters): ")
        if len(password) < MIN_PASSWORD_LENGTH:
            raise ValueError(f"The password must be at least {MIN_PASSWORD_LENGTH} characters")
        if getpass("Project password again: ") != password:
            raise ValueError("The passwords don't match")
        print("There is no way to recover a lost project password.")
        self.project = Project.create(location / name, config, password)
        print(f"Created project {name!r} in {self.project.path}")
        self.project_menu()

    def project_menu(self) -> None:
        """Check connectivity, then show the menu of the open project until the user closes it."""
        try:
            self.project.check_connectivity(self.confirm_host_key)
        except (ValueError, OSError) as error:  # e.g. hosts.enc locked while storing a key: the project stays open
            print(f"Error: {error}", file=sys.stderr)
        while self.project is not None:
            print()
            print(f"Project: {self.project.config.name} ({len(self.project.hosts)} hosts)")
            connectivity = self.project.connectivity
            connected = sum(reason is None for reason in connectivity.values())  # True counts as 1
            print(f"  1. Show hosts ({connected} connected, {len(connectivity) - connected} not)")
            print("  2. Add host")
            print("  3. Remove host")
            print("  4. Show log")
            print("  5. Scan")
            print("  q. Close project")
            choice = self.ask("Choose: ")
            # Caught here, not in run, so an error keeps the user in the project menu with the project open
            try:
                if choice == "1":
                    ips = []
                    for host in self.project.hosts:
                        ips.append(host.ip)
                    self.show_hosts(ips)
                elif choice == "2":
                    self.add_host_menu()
                elif choice == "3":
                    self.remove_host_menu()
                elif choice == "4":
                    self.show_log_menu()
                elif choice == "5":
                    self.scan_menu()
                elif choice.lower() == "q":
                    self.project = None
                else:
                    print("Please type 1, 2, 3, 4, 5 or q.", file=sys.stderr)
            except (ValueError, OSError) as error:
                print(f"Error: {error}", file=sys.stderr)

    def show_hosts(self, ips: list[str]) -> None:
        """Print a table row per IP, numbered from 1 in list order.

        An IP of a host in the project shows that host's details and connectivity. An IP that isn't (e.g. a host
        removed since a scan) shows "-" and "not in the project". The numbers are only for this list (choose_host
        asks for one), they aren't stored. Passwords are never shown, only whether there is an enable password."""
        print()
        if not ips:
            print("No hosts yet.")
            return
        print(f"{'#':<4}{'IP':<17}{'Username':<17}{'Hostname':<17}{'Privilege':<11}{'Enable password':<17}Connected")
        for number, ip in enumerate(ips, start=1):
            host = None
            for project_host in self.project.hosts:
                if project_host.ip == ip:
                    host = project_host
                    break  # no two hosts share an IP
            if host is None:
                print(f"{number:<4}{ip:<17}{'-':<17}{'-':<17}{'-':<11}{'-':<17}not in the project")
                continue
            # None means not read from the device yet. The hostname is device text, but Host only accepts valid ones.
            hostname = host.hostname if host.hostname is not None else "-"
            level = str(host.privilege_level) if host.privilege_level is not None else "-"
            enable = "set" if host.enable_password is not None else "not set"
            if host.ip not in self.project.connectivity:
                connected = "not checked"
            elif self.project.connectivity[host.ip] is None:
                connected = "OK"
            else:
                connected = make_printable(self.project.connectivity[host.ip])  # the reason can hold device text
            print(f"{number:<4}{host.ip:<17}{host.ssh_username:<17}{hostname:<17}{level:<11}{enable:<17}{connected}")

    def scan_menu(self) -> None:
        """Show the scan menu, where the user picks a type of scan, until the user goes back.

        An error from a scan goes up to project_menu, which shows it (back in the project menu)."""
        while True:
            print()
            print("Scan")
            print("  1. Static scan")
            print("  C. Check Scan")
            print("  R. Export report")
            print("  q. Back")
            choice = self.ask("Choose: ")
            choice = choice.lower()
            if choice == "1":
                self.run_scan_menu(StaticScan())
            elif choice == "c":
                self.run_check_scan_menu()
            elif choice == "r":
                self.run_export_report_menu()
            elif choice == "q":
                return
            else:
                print("Please type 1, c, r or q.", file=sys.stderr)

    def run_check_scan_menu(self) -> None:
        """Pick a scan with choose_scan, ask whether to check all its hosts or one, check it and print its findings.

        For one host, every IP in the scan can be picked, also one removed from the project since. A host the scan
        couldn't connect to isn't checked (no data): the menu says so. q goes back. Raises ValueError for a number
        that isn't in a list, an answer that isn't a or o, or a damaged index.json, and OSError if index.json
        can't be read (project_menu shows both)."""
        scan = self.choose_scan()
        if scan is None:  # no scans, or q
            return
        host_ip = None  # None = every host in the scan
        which = input("Check all hosts or one? [A/o]: ").strip().lower()
        if which not in ("", "a", "o"):
            raise ValueError(f"{which!r} is not a or o")
        if which == "o":
            ips = sorted(scan.get_host_ips())  # a set has no order: sorted gives the same numbers every time
            if not ips:
                print("This scan has no hosts.")
                return
            host_ip = self.choose_host(ips)
            if host_ip is None:  # q
                return
            if host_ip in scan.errors:  # nothing was collected, so "No findings." would look like a clean host
                reason = make_printable(scan.errors[host_ip])  # the reason can hold device text
                print(f"{host_ip} couldn't be connected to during this scan, so there is nothing to check: {reason}")
                return
        self.project.check_scan(scan, host_ip)
        if not (ADVISORIES_FOLDER / "index.json").is_file():  # check() then skipped the vulnerability rule
            print("No advisory data yet: known vulnerabilities were not checked.")
        self.print_findings(scan)

    def run_export_report_menu(self) -> None:
        """Pick a scan, ask text or CSV and the folder, warn that the report isn't encrypted, and export it only
        if the user answers y. Prints the file's path.

        q while picking, or anything but y at the warning, exports nothing. Raises ValueError for an answer that
        isn't t or c, a folder that doesn't exist or a number not in the list, FileExistsError if that report
        file exists, and OSError if it can't be written (project_menu shows them)."""
        scan = self.choose_scan()
        if scan is None:  # no scans, or q
            return
        answer = input("Text or CSV? [T/c]: ").strip().lower()
        if answer == "" or answer == "t":
            kind = "txt"
        elif answer == "c":
            kind = "csv"
        else:
            raise ValueError(f"{answer!r} is not t or c")
        folder = Path(self.ask("Folder to export to: ")).expanduser()
        if not folder.is_dir():  # checked before the warning, so nobody confirms a folder that isn't there
            raise ValueError(f"{folder} is not an existing folder")
        print("The report is NOT encrypted: it lists this network's weaknesses in plain text.")
        answer = input(f"Write it to {folder}? [y/N]: ").strip().lower()
        if answer != "y":
            print("Nothing exported.")
            return
        advisories_checked = (ADVISORIES_FOLDER / "index.json").is_file()  # check() skips the rule without it
        path = self.project.export_report(scan, folder, kind, advisories_checked)
        print(f"Report written to {path}")

    def choose_scan(self) -> Scan | None:
        """Show the project's scans (number, time, summary) and ask for the number of one. Returns that scan, or
        None if the project has no scans (says so) or the user typed q.

        The list is project.scans: the scans loaded with the project plus those made since. Raises ValueError
        for a number that isn't in the list (project_menu shows it)."""
        if not self.project.scans:
            print("No scans stored on disk.")
            return None
        for number, scan in enumerate(self.project.scans, start=1):
            print(f"  {number}. {scan.performed_at:%Y-%m-%d %H:%M:%S}: {scan.summary()}")
        answer = self.ask("Number of the scan (q to go back): ")
        if answer.lower() == "q":
            return None
        # isascii first: isdigit alone would accept ², which int() refuses
        if not answer.isascii() or not answer.isdigit() or not 1 <= int(answer) <= len(self.project.scans):
            raise ValueError(f"{answer!r} is not a scan number from 1 to {len(self.project.scans)}")
        return self.project.scans[int(answer) - 1]  # the list shows 1, 2, 3..., the list index starts at 0

    def run_scan_menu(self, scan: Scan) -> None:
        """Run scan on the hosts that logged in at the last connectivity check and print its summary.

        Then ask whether to check it now: yes checks it (logged) and prints the findings, anything else
        leaves it unchecked (it can be checked later). Raises OSError if the scan can't be saved, and
        ValueError if index.json is damaged (project_menu shows both)."""
        if None not in self.project.connectivity.values():  # None = a host that logged in
            print()
            print("No connected hosts to scan.")
            return
        self.project.run_scan(scan)  # fills scan in place, so the returned object isn't needed here
        print(scan.summary())
        answer = input("Check it for problems now? [y/N]: ").strip().lower()
        if answer != "y":
            return
        self.project.check_scan(scan)
        if not (ADVISORIES_FOLDER / "index.json").is_file():  # check() then skipped the vulnerability rule
            print("No advisory data yet: known vulnerabilities were not checked.")
        self.print_findings(scan)  # TEMPORARY: to see the findings while testing in the lab

    def print_findings(self, scan: Scan) -> None:
        """TEMPORARY, for testing in the lab: print every field of every finding in the scan. Remove later.

        Each line is made printable: a finding can hold device text (where, later)."""
        if not scan.findings:
            print("No findings.")
            return
        for finding in scan.findings:
            print()
            print(f"=== {finding.severity.value}: {finding.rule} on {finding.host_ip} ===")
            print(f"rule:           {make_printable(finding.rule)}")
            print(f"host_ip:        {finding.host_ip}")
            print(f"severity:       {finding.severity.value}")
            print(f"where:          {make_printable(finding.where) or '(the whole device)'}")
            print(f"origin_command: {make_printable(finding.origin_command)}")
            print(f"problem:        {make_printable(finding.problem)}")
            print("fix:")
            for line in finding.fix.splitlines():  # the fix is several lines of commands
                print(f"    {make_printable(line)}")

    def show_log_menu(self) -> None:
        """Show the log menu of the open project until the user goes back. Only reads the log in memory.

        The filters start empty every time the menu opens, and Show only shows the entries that match them."""
        filters = LogFilter()
        while True:
            title = f"Log ({len(self.project.log.entries)} total entries)"
            if filters:  # at least one filter is set (LogFilter.__bool__)
                filtered_entries = self.project.log.find(
                    level=filters.level,
                    category=filters.category,
                    text=filters.text,
                    since=filters.since,
                    from_number=filters.from_number,
                    to_number=filters.to_number,
                )
                title += f" -> {len(filtered_entries)} match"
            level = filters.level.value if filters.level is not None else "any"
            print()
            print(title)
            print("  1. Show")
            print(f"  2. Level ({level})")
            print(f"  3. Category ({filters.category.value if filters.category is not None else 'any'})")
            print(f"  4. Message ({filters.text if filters.text is not None else 'any'})")
            print(f"  5. Number Range ({filters.from_number if filters.from_number is not None else 'any'} to {filters.to_number if filters.to_number is not None else 'any'})")
            print(f"  6. Since Date/Time ({filters.since.strftime('%Y-%m-%d %H:%M:%S') if filters.since is not None else 'any'})")
            print("  q. Back")
            choice = self.ask("Choose: ")
            if choice == "1":
                if filters:
                    self.show_log(filtered_entries)
                else:
                    self.show_log(self.project.log.entries)
            elif choice == "2":
                filters.level = self.choose_from_enum("Level", LogLevel)
            elif choice == "3":
                filters.category = self.choose_from_enum("Category", LogCategory)   
            elif choice == "4":
                filters.text = input("Message: ").strip() or None
            elif choice == "5":
                # Both are asked before checking, and nothing changes unless both are fine.
                from_number = input("From number (Enter for any): ").strip()
                to_number = input("To number (Enter for any): ").strip()
                if from_number and not (from_number.isascii() and from_number.isdigit()):
                    print(f"Error: {from_number!r} is not a whole number. Nothing changed.", file=sys.stderr)
                elif to_number and not (to_number.isascii() and to_number.isdigit()):
                    print(f"Error: {to_number!r} is not a whole number. Nothing changed.", file=sys.stderr)
                elif from_number and to_number and int(from_number) > int(to_number):
                    print(f"Error: from ({from_number}) is bigger than to ({to_number}). Nothing changed.", file=sys.stderr)
                else:
                    filters.from_number = int(from_number) if from_number else None
                    filters.to_number = int(to_number) if to_number else None
            elif choice == "6":
                since_date = input("Since (YYYY-MM-DD HH:MM:SS, Enter for any): ").strip()
                if not since_date:
                    filters.since = None
                else:
                    try:
                        filters.since = datetime.strptime(since_date, "%Y-%m-%d %H:%M:%S")
                    except ValueError:  # caught here, so a typo keeps the other filters and the log menu
                        print("Invalid date format. Please use YYYY-MM-DD HH:MM:SS.", file=sys.stderr)
            elif choice.lower() == "q":
                return
            else:
                print("Please type 1, 2, 3, 4, 5, 6 or q.", file=sys.stderr)

    def advisory_menu(self) -> None:
        """Check Cisco's advisory data and offer to update what is out of date. Runs once, at program start.

        Nothing is downloaded unless the user answers y.
        Raises OSError if the check or a download fails, and ValueError if Cisco's changes.csv or our
        index.json is damaged (run shows both)."""
        advisory_changes = check_advisories(ADVISORIES_FOLDER)
        if len(advisory_changes.paths) > 0:
            print(f"{len(advisory_changes.paths)} Cisco advisories out of date.")
            choice = input("Update them now? [y/N]: ").strip().lower()
            if choice == "y":
                print("Downloading and updating the advisories... This may take a while.")
                update_advisories(ADVISORIES_FOLDER, advisory_changes, progress=self.show_download_progress)
                advisory_count = len(load_index(ADVISORIES_FOLDER))
                print(f"{advisory_count} Cisco advisories up to date.")
                return
            if choice not in ("", "n"):
                print(f"{choice!r} is not y or n. Advisory data not updated.", file=sys.stderr)
            else:
                print("Advisory data not updated.")
                advisories = load_index(ADVISORIES_FOLDER)
                if advisories is None:
                    print("No advisory data yet: known vulnerabilities can't be checked.")
                    return
                else:
                    print(f"{len(advisories)} Cisco advisories loaded. {len(advisory_changes.paths)} out of date.")
                    return
        advisories = load_index(ADVISORIES_FOLDER)
        if advisories is None:
            print("No advisory data yet: known vulnerabilities can't be checked.")
            return
        else:
            print(f"{len(advisories)} Cisco advisories loaded. {len(advisory_changes.paths)} out of date.")

    def show_download_progress(self, done: int, total: int) -> None:
        """Print download progress every PROGRESS_EVERY files, and at the last one.

        Passed to update_advisories as its progress function."""
        if done % PROGRESS_EVERY == 0 or done == total:
            print(f"Downloaded {done}/{total} advisory files.")

    def choose_from_enum(self, title: str, enum_class: type[Enum]) -> Enum | None:
        """Print the members of enum_class numbered from 1 and return the one chosen.

        Enter returns None (any). Any other answer that isn't a listed number asks again."""
        members = list(enum_class)  # the members in the order they are defined
        print()
        print(title)
        for number, member in enumerate(members, start=1):
            print(f"  {number}. {member.value}")
        while True:
            answer = input("Number (Enter for any): ").strip()
            if answer == "":
                return None
            if answer.isascii() and answer.isdigit() and 1 <= int(answer) <= len(members):
                return members[int(answer) - 1]
            print(f"Please type a number from 1 to {len(members)}, or press Enter.", file=sys.stderr)

    def show_log(self, entries: list[LogEntry]) -> None:
        """Print these log entries in the order given, as a table, a page at a time with print_as_pages.

        Entries without a number (warnings about damaged lines, never in the file) show - as number.
        Messages go through make_printable, since they can contain device text."""
        print()
        if not entries:
            print("No log entries to show.")
            return
        header = f"{'#':<6}{'Time':<21}{'Level':<10}{'Category':<10}Message"
        rows = []
        for entry in entries:
            number = str(entry.number) if entry.number is not None else "-"
            time = entry.time.strftime("%Y-%m-%d %H:%M:%S")  # to the second, the file keeps the full time
            level = entry.level.value
            category = entry.category.value
            rows.append(f"{number:<6}{time:<21}{level:<10}{category:<10}{make_printable(entry.message)}")
        self.print_as_pages(header, rows)

    def print_as_pages(self, header: str, rows: list[str]) -> None:
        """Print the header and rows one page of PAGE_SIZE rows at a time, like the more command.

        After every page but the last, Enter shows the next page and q goes back.
        Any other answer asks again. The header is repeated on every page."""
        for start in range(0, len(rows), PAGE_SIZE):
            print(header)
            for row in rows[start : start + PAGE_SIZE]:
                print(row)
            shown = min(start + PAGE_SIZE, len(rows))
            if shown == len(rows):
                return  # last page: nothing more to ask
            while True:
                answer = input(f"-- More ({shown} of {len(rows)}) -- Enter for more, q to go back: ").strip().lower()
                if answer == "":
                    break  # out of the while: on to the next page
                if answer == "q":
                    return
                print("Please press Enter or type q.", file=sys.stderr)

    def add_host_menu(self) -> None:
        """Ask for a new host's IP, SSH login and enable password, and add it to the open project.

        Enter at the enable password means the host has none (None).
        Raises ValueError for a bad answer or an IP that is already in the project (Host and
        add_host check them), and OSError if hosts.enc can't be saved. Nothing is added then."""
        print()
        print("Add host")
        ip = self.ask("IP address: ")
        username = self.ask("SSH username: ")
        password = getpass("SSH password: ")  # not stripped: spaces can be part of a password
        # Host refuses "" on purpose, so Enter has to become None here. Not stripped either.
        enable_password = getpass("Enable password (Enter for none): ") or None
        host = Host(ip, username, password, enable_password=enable_password)
        self.project.add_host(host)
        print(f"Added host {host.ip}")
        self.project.check_connectivity(self.confirm_host_key)
        reason = self.project.connectivity.get(host.ip)  # None: logging in worked
        if reason is not None:
            print(reason, file=sys.stderr)  # e.g. "Could not connect to 192.0.2.20: Authentication to device failed."

    def choose_host(self, ips: list[str]) -> str | None:
        """Show the IPs with show_hosts and ask for the number of one. Return that IP, or None for q.

        The caller checks first that ips isn't empty. Raises ValueError for a number that isn't in the list."""
        self.show_hosts(ips)
        answer = self.ask("Number of the host (q to go back): ")
        if answer.lower() == "q":
            return None
        # isascii first: isdigit alone would accept ², which int() refuses
        if not answer.isascii() or not answer.isdigit() or not 1 <= int(answer) <= len(ips):
            raise ValueError(f"{answer!r} is not a host number from 1 to {len(ips)}")
        return ips[int(answer) - 1]  # the list shows 1, 2, 3..., the list index starts at 0

    def remove_host_menu(self) -> None:
        """Show the hosts, ask for the number of one, confirm, and remove it from the open project.

        q goes back and Enter or n at the confirmation keeps the host. Raises ValueError for a
        number that isn't in the list or an answer that isn't y or n, and OSError if hosts.enc
        can't be saved. Nothing is removed then."""
        if not self.project.hosts:
            print()
            print("No hosts to remove.")
            return
        ips = []
        for host in self.project.hosts:
            ips.append(host.ip)
        ip = self.choose_host(ips)
        if ip is None:  # q
            return
        confirm = input(f"Remove {ip}? Its login is deleted too. [y/N]: ").strip().lower()
        if confirm not in ("", "y", "n"):
            raise ValueError(f"{confirm!r} is not y or n")
        if confirm != "y":
            print("Nothing removed.")
            return
        self.project.remove_host(ip)
        print(f"Removed host {ip}")

    def load_project_menu(self) -> None:
        """Ask for a project's folder, load it, deal with its issues, and open its project menu.

        Raises ValueError for a folder that isn't a project, a wrong password or a damaged project file. run shows the
        error, and no project is opened."""
        print()
        print("Load project")
        path = Path(self.ask("Project folder: ")).expanduser()
        if not path.is_dir():
            raise ValueError(f"{path} is not a folder")
        if not (path / "config.enc").is_file():
            raise ValueError(f"{path} is not a netaudit project (it has no config.enc)")
        password = getpass("Project password: ")
        project = Project.load(path, password)
        print(f"Loaded project {project.config.name!r} ({len(project.hosts)} hosts)")
        print(f" Testing connectivity to hosts, this may take a while...")
        if not self.missing_folders_menu(project):
            return  # the user chose to close the project
        self.project = project  # only now, so a failure above never leaves a half-opened project
        self.project_menu()

    def missing_folders_menu(self, project: Project) -> bool:
        """If project folders are missing, ask what to do. Return False if the user wants to close the project."""
        if ProjectIssue.MISSING_FOLDER not in project.issues:
            return True
        folders = project.issues[ProjectIssue.MISSING_FOLDER]
        while True:
            print()
            print("These project folders are missing: " + ", ".join(folders))
            print("  1. Create them")
            print("  2. Continue without them")
            print("  q. Close the project")
            choice = self.ask("Choose: ")
            if choice == "1":
                project.create_missing_folders()
                print("Created the missing folders.")
                return True
            if choice == "2":
                return True
            if choice.lower() == "q":
                return False
            print("Please type 1, 2 or q.", file=sys.stderr)

    def confirm_host_key(self, ip: str, fingerprint: str) -> bool:
        """Ask whether to trust a device seen for the first time. Return True only for y.

        Passed to Connection as its ConfirmHostKey. It runs inside the SSH connect, so a wrong answer asks
        again instead of raising: an error there would only show up as a confusing connection failure."""
        print()
        print(f"New device {ip}. Its host key fingerprint is:")
        print(f"  {fingerprint}")
        print("Only trust it if you are sure this is your device.")
        while True:
            answer = input("Trust it and store the key? [y/N]: ").strip().lower()
            if answer in ("", "n"):
                return False
            if answer == "y":
                return True
            print("Please type y or n.", file=sys.stderr)

    def ask(self, prompt: str) -> str:
        """Ask until the user types something, and return it without spaces at the ends."""
        while True:
            answer = input(prompt).strip()
            if answer:
                return answer
            print("Please type a value.", file=sys.stderr)

    def ask_number(self, prompt: str, default: int) -> int:
        """Ask for a whole number. Enter alone gives the default. Raises ValueError for anything else."""
        answer = input(prompt).strip()
        if not answer:
            return default
        if not answer.isascii() or not answer.isdigit():  # isdigit alone would accept ², which int() refuses
            raise ValueError(f"{answer!r} is not a whole number")
        return int(answer)


def is_safe_folder_name(name: str) -> bool:
    """Return True if name can be used as a folder name on Windows, Linux and macOS.

    Only letters, digits, spaces, - and _, at most 64 characters, no space at either end,
    and not a name Windows reserves (like CON or NUL). So no path parts like .. or C: either."""
    if not 1 <= len(name) <= 64 or name != name.strip():
        return False
    if name.upper() in WINDOWS_RESERVED_NAMES:
        return False
    for character in name:
        if not (character.isalnum() or character in " -_"):
            return False
    return True


def make_printable(text: str) -> str:
    """Return text with every character that isn't printable shown as its escape code, like \n or \x1b.

    Use it on device text and log messages before printing them: a line break could fake an extra
    line, and an escape character (\x1b) could send control codes to the terminal."""
    result = []
    for character in text:
        if character.isprintable():
            result.append(character)
        else:
            # repr("\n") is the 4 characters '\n' with the quotes, [1:-1] cuts the quotes off.
            result.append(repr(character)[1:-1])
    return "".join(result)
