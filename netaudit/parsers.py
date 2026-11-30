"""Parsers: turn a show command's raw output into facts. Facts only: deciding what is a problem is for the rules.

Device output is untrusted. Each value is found with a simple regular expression, and a value that isn't
found is None, so rules must treat None as unknown, never as passed."""

import re
from datetime import datetime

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
        # As the device writes it, e.g. "56 minutes". strip: a \r could be left at the end
        self.uptime: str | None = uptime_line.group(2).strip() if uptime_line else None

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
