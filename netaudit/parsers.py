"""Parsers: turn a show command's raw output into facts. Facts only: deciding what is a problem is for the rules.

Device output is untrusted. Each value is found with a simple regular expression, and a value that isn't
found is None, so rules must treat None as unknown, never as passed."""

import re
from datetime import datetime, timedelta

from netaudit.host import is_valid_hostname


class ParseShowVersion:
    """The facts netaudit reads from 'show version'. None = not found in the output."""

    def __init__(self, output: str) -> None:
        """Read the facts from the raw output of 'show version'. Never raises: what isn't found is None."""
        # "Switch uptime is 56 minutes": the hostname, then the uptime to the end of the line
        uptime_line = re.search(r"^(\S+) uptime is (.+)$", output, re.MULTILINE)
        hostname = uptime_line.group(1) if uptime_line else None
        # Device text: only a valid Cisco hostname is kept
        self.hostname: str | None = hostname if is_valid_hostname(hostname) else None
        # The uptime as a length of time, so rules can compare it: "2 years, 3 weeks, 1 day, 4 hours, 5 minutes"
        # becomes timedelta(days=751, minutes=245). A year counts as 365 days, a week as 7.
        self.uptime: timedelta | None = None
        if uptime_line:
            days = 0
            minutes = 0
            # findall gives every (number, unit) pair, e.g. [("2", "year"), ("3", "week"), ...].
            # "year" also matches "years", as the pattern only needs the start of the word.
            for number, unit in re.findall(r"(\d+) (year|week|day|hour|minute)", uptime_line.group(2)):
                if unit == "year":
                    days += int(number) * 365
                elif unit == "week":
                    days += int(number) * 7
                elif unit == "day":
                    days += int(number)
                elif unit == "hour":
                    minutes += int(number) * 60
                else:  # minute
                    minutes += int(number)
            self.uptime = timedelta(days=days, minutes=minutes)

        # "Cisco IOS Software ..., Linux Software (X86_64BI_LINUX_L2-ADVENTERPRISEK9-M), Version 17.18.2, ..."
        # The image is the first (...) on that line, the version runs up to the next space or comma
        image = re.search(r"^Cisco IOS.*?\(([^)]+)\)", output, re.MULTILINE)
        self.image: str | None = image.group(1) if image else None  # e.g. "X86_64BI_LINUX_L2-ADVENTERPRISEK9-M"
        version = re.search(r"^Cisco IOS.*?, Version ([^\s,]+)", output, re.MULTILINE)
        self.version: str | None = version.group(1) if version else None  # e.g. "17.18.2"

        # "Configuration register is 0x0"
        config_register = re.search(r"^Configuration register is (\S+)", output, re.MULTILINE)
        # e.g. "0x2102" (normal), or "0x0" on IOL. A rule must look for 0x2142: the device ignores its startup
        # config at boot (password recovery). Dangerous on a production device: anyone with console access is in.
        self.config_register: str | None = config_register.group(1) if config_register else None
        # "Configuration register is 0x0 (will be 0x2142 at next reload)": someone changed it, and the new value
        # is used at the next boot. None when the line has no "will be" part (no change pending).
        next_register = re.search(
            r"^Configuration register is \S+ \(will be (\S+) at next reload\)", output, re.MULTILINE
        )
        self.next_config_register: str | None = next_register.group(1) if next_register else None

        # "Last reload reason: Unknown reason". Others are e.g. "Reload Command" and "power-on"
        reload_reason = re.search(r"^Last reload reason: (.+)$", output, re.MULTILINE)
        self.last_reload_reason: str | None = reload_reason.group(1).strip() if reload_reason else None

        # "Compiled Fri 19-Dec-25 03:28 by mcpre": the weekday is skipped, the date and time are read.
        # When the IOS image was compiled, to see how old the software is.
        compiled_line = re.search(r"^Compiled \S+ (\S+ \d\d:\d\d)", output, re.MULTILINE)
        self.compiled: datetime | None = None
        if compiled_line:
            try:
                # "19-Dec-25 03:28": %d day, %b month as Jan-Dec, %y year in two digits, %H:%M hours and minutes
                self.compiled = datetime.strptime(compiled_line.group(1), "%d-%b-%y %H:%M")
            except ValueError:  # strptime raises ValueError for text that doesn't fit the format
                pass  # stays None: unknown

        # "The password-recovery mechanism is enabled." on Catalyst switches, "disabled" after
        # no service password-recovery. IOL, routers and older images don't print it: then None (unknown).
        recovery_line = re.search(r"password-recovery mechanism is (enabled|disabled)", output, re.IGNORECASE)
        self.password_recovery: bool | None = None
        if recovery_line:
            self.password_recovery = recovery_line.group(1).lower() == "enabled"  # True or False


class ParseShowRunningConfig:
    """The structure of 'show running-config': every top-level line and the indented lines under it.

    Rules ask it what they need, e.g. "ip http server" in sections, or the lines of
    sections["interface Ethernet0/0"]. Known limit: the text of a banner isn't indented, so its lines would
    look like top-level lines."""

    def __init__(self, output: str) -> None:
        """Read the sections from the raw output of 'show running-config'. Never raises.

        sections maps each top-level line to its indented lines, stripped, in order: [] if it has none,
        e.g. {"hostname Switch": [], "interface Ethernet0/0": ["switchport mode access"]}."""
        self.sections : dict[str, list[str]] = {}  # top-level line -> the indented lines under it
        current_section : str | None = None  # the top-level line the next indented line belongs to
        for line in output.splitlines():
            if line.strip().startswith("!"):  # "!" lines are separators and comments, never config
                continue
            # Not config: empty lines, the header before the config, and the "end" line after it
            if len(line.strip()) == 0 or line.startswith("end") or line.startswith("Building configuration") or line.startswith("Current configuration"):
                continue
            elif line.startswith(" ") and current_section is not None:
                self.sections[current_section].append(line.strip())  # add to the current section
            else:
                current_section = line.strip()  # new section header
                self.sections[current_section] = []  # initialize the list for this section


class ParseShowInterfacesSwitchport:
    """The facts from 'show interfaces switchport': for every switch port, the "Key: Value" lines under its
    "Name:" line, e.g. its administrative mode, even when that is the default and not in the running-config.

    A router or a device without switch ports prints nothing for it, so ports is then {}. Lines without
    ": " are skipped: a long VLAN list continues on the next line, so such a value can be cut short."""

    def __init__(self, output: str) -> None:
        """Read every port block from the raw output of 'show interfaces switchport'. Never raises.

        ports maps each port name to its fields, keys and values as the device prints them, e.g.
        {"Et0/1": {"Switchport": "Enabled", "Administrative Mode": "dynamic desirable", ...}}."""
        self.ports: dict[str, dict[str, str]] = {}  # port name -> field name -> value
        current_port: str | None = None  # the port the next "Key: Value" line belongs to
        for line in output.splitlines():
            # "Administrative Mode: dynamic desirable" -> "Administrative Mode", ": ", "dynamic desirable"
            key, separator, value = line.strip().partition(": ")
            if separator == "":  # no ": " in the line: empty lines, the rest of a long VLAN list
                continue
            if key == "Name":  # "Name: Et0/1" starts the next port
                current_port = value
                self.ports[current_port] = {}
            elif current_port is not None:  # a field of the current port
                self.ports[current_port][key] = value
