"""Findings: the problems that rules find in a scan's data."""

from dataclasses import dataclass
from enum import Enum


class Severity(Enum):
    """How bad a finding is."""

    INFO = "INFO"  # worth knowing, not a problem
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


@dataclass(kw_only=True)
class Finding:
    """One problem found on one host by one rule. A rule returns a list of these, empty if all is well."""

    rule: str  # which rule found it, e.g. "config-register"
    host_ip: str  # an IP, never a Host object (it holds passwords)
    severity: Severity
    problem: str  # what is wrong, e.g. "The configuration register is 0x2142, not 0x2102"
    fix: str  # how to fix it, e.g. the IOS commands
    where: str = ""  # an interface or line, "" for the whole device
    origin_command: str = ""  # the command that produced the data the rule checked, e.g. "show version"
