"""Parsers: turn a show command's raw output into facts. Facts only: deciding what is a problem is for the rules.

Device output is untrusted. Each value is found with a simple regular expression, and a value that isn't
found is None, so rules must treat None as unknown, never as passed."""

import re
from dataclasses import dataclass
from datetime import datetime

from netaudit.host import is_valid_hostname


@dataclass
class ShowVersion:
    """The facts netaudit reads from 'show version'. None = not found in the output."""

    hostname: str | None  # checked with is_valid_hostname, None if it isn't valid
    version: str | None  # e.g. "17.18.2"
    image: str | None  # e.g. "X86_64BI_LINUX_L2-ADVENTERPRISEK9-M"
    uptime: str | None  # as the device writes it, e.g. "56 minutes"
    # e.g. "0x2102" (normal), or "0x0" on IOL. A rule must look for 0x2142: the device ignores its startup
    # config at boot (password recovery). Dangerous on a production device: anyone with console access is in.
    config_register: str | None
    last_reload_reason: str | None  # e.g. "Unknown reason", "Reload Command", "power-on"
    compiled: datetime | None  # when the IOS image was compiled, to see how old the software is

    @classmethod
    def parse(cls, output: str) -> "ShowVersion":
        """Read the facts from 'show version' output. Never raises: what isn't found is None."""
        # "Switch uptime is 56 minutes": the hostname, then the uptime to the end of the line
        uptime_line = re.search(r"^(\S+) uptime is (.+)$", output, re.MULTILINE)
        hostname = uptime_line.group(1) if uptime_line else None
        if not is_valid_hostname(hostname):  # device text: only a valid Cisco hostname is kept
            hostname = None
        # "Cisco IOS Software ..., Linux Software (X86_64BI_LINUX_L2-ADVENTERPRISEK9-M), Version 17.18.2, ..."
        # The image is the first (...) on that line, the version runs up to the next space or comma
        image = re.search(r"^Cisco IOS.*?\(([^)]+)\)", output, re.MULTILINE)
        version = re.search(r"^Cisco IOS.*?, Version ([^\s,]+)", output, re.MULTILINE)
        # "Configuration register is 0x0"
        config_register = re.search(r"^Configuration register is (\S+)", output, re.MULTILINE)
        # "Last reload reason: Unknown reason"
        reload_reason = re.search(r"^Last reload reason: (.+)$", output, re.MULTILINE)
        # "Compiled Fri 19-Dec-25 03:28 by mcpre": the weekday is skipped, the date and time are read
        compiled_line = re.search(r"^Compiled \S+ (\S+ \d\d:\d\d)", output, re.MULTILINE)
        compiled = None
        if compiled_line:
            try:
                # "19-Dec-25 03:28": %d day, %b month as Jan-Dec, %y year in two digits, %H:%M hours and minutes
                compiled = datetime.strptime(compiled_line.group(1), "%d-%b-%y %H:%M")
            except ValueError:  # strptime raises ValueError for text that doesn't fit the format
                pass  # stays None: unknown
        return cls(
            hostname=hostname,
            version=version.group(1) if version else None,
            image=image.group(1) if image else None,
            uptime=uptime_line.group(2).strip() if uptime_line else None,  # strip: a \r could be left at the end
            config_register=config_register.group(1) if config_register else None,
            last_reload_reason=reload_reason.group(1).strip() if reload_reason else None,
            compiled=compiled,
        )
