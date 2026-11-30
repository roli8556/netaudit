"""Rules: each one takes parsed facts from one host and returns the problems it finds, as a list of Findings.

A rule never connects, parses or prints. An empty list means the rule found nothing."""

from netaudit.findings import Finding, Severity
from netaudit.parsers import ParseShowVersion

# Uptime limits for check_uptime, in days. Cisco releases updates about twice a year.
UPTIME_LOW_DAYS = 182  # about 6 months
UPTIME_MEDIUM_DAYS = 365  # 1 year
UPTIME_HIGH_DAYS = 2 * 365  # 2 years


def check_config_register(host_ip: str, facts: ParseShowVersion) -> list[Finding]:
    """Config register 0x2142 means the device ignores its startup config at boot (password recovery mode).
    Takes output from show version command.
    Returns one HIGH finding if the register is 0x2142 now, or will be at the next reload, else none.
    Other values (0x2102, 0x0 on IOL) and an unknown register are not a problem here."""
    findings = []
    current = facts.config_register
    upcoming = facts.next_config_register  # None if no change is pending
    # None (unknown) is never "0x2142", so it gives no finding. lower(): the device could write 0X2142
    if (current is not None and current.lower() == "0x2142") or (
        upcoming is not None and upcoming.lower() == "0x2142"
    ):
        findings.append(
            Finding(
                rule="config-register",
                host_ip=host_ip,
                severity=Severity.HIGH,
                problem="The configuration register is 0x2142, now or after the next reload: the device skips its "
                "startup configuration at boot (password recovery). Anyone at the console gets a device with no "
                "passwords.",
                fix="configure terminal\n config-register 0x2102\nend\ncopy running-config startup-config",
                origin_command="show version",
            )
        )
    return findings


def check_uptime(host_ip: str, facts: ParseShowVersion) -> list[Finding]:
    """A device that hasn't reloaded in a long time hasn't had a software update in that time either.

    Takes output from show version command. Longer than 6 months is LOW, 1 year MEDIUM, 2 years HIGH.
    An unknown uptime gives no finding."""
    if facts.uptime is None:
        return []
    days = facts.uptime.days  # whole days in the timedelta
    # From the highest limit down: the first that is passed decides the severity
    if days > UPTIME_HIGH_DAYS:
        severity = Severity.HIGH
    elif days > UPTIME_MEDIUM_DAYS:
        severity = Severity.MEDIUM
    elif days > UPTIME_LOW_DAYS:
        severity = Severity.LOW
    else:
        return []
    compiled = f"{facts.compiled:%Y-%m-%d}" if facts.compiled is not None else "unknown"
    return [
        Finding(
            rule="uptime",
            host_ip=host_ip,
            severity=severity,
            problem=f"The device has been up for {days} days: it has had no software update in that time, "
            f"and Cisco releases updates about twice a year. Its IOS image was compiled {compiled}.",
            fix="Check Cisco's security advisories for this IOS version, upgrade to a current release in a "
            "maintenance window, and reload.",
            origin_command="show version",
        )
    ]


def run_rules(host_ip: str, outputs: dict[str, str]) -> list[Finding]:
    """Parse one host's outputs and run every rule that has the facts it needs. Returns all the findings.
    Runs all the rule check functions
    outputs maps a command to the device's raw output; failed commands must already be left out."""
    findings = []
    if "show version" in outputs: # All rules that need show version.
        facts = ParseShowVersion(outputs["show version"])
        findings.extend(check_config_register(host_ip, facts))
        findings.extend(check_uptime(host_ip, facts))
    return findings
