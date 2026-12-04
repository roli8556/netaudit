"""Rules: each one takes parsed facts from one host and returns the problems it finds, as a list of Findings.

A rule never connects, parses or prints. An empty list means the rule found nothing."""

from datetime import datetime

from netaudit.advisories import Advisory
from netaudit.findings import Finding, Severity
from netaudit.parsers import ParseShowVersion

# Uptime limits for check_uptime, in days. Cisco releases updates about twice a year.
UPTIME_LOW_DAYS = 182  # about 6 months
UPTIME_MEDIUM_DAYS = 365  # 1 year
UPTIME_HIGH_DAYS = 2 * 365  # 2 years

# Software age limits for check_software_age, in days since the IOS image was compiled (decided by me).
SOFTWARE_AGE_LOW_DAYS = 365  # 1 year
SOFTWARE_AGE_MEDIUM_DAYS = 2 * 365  # 2 years
SOFTWARE_AGE_HIGH_DAYS = 3 * 365  # 3 years

# Cisco's severity word in an advisory -> ours. CRITICAL counts as HIGH (decided: Severity stays as it is).
# Anything else, or no score at all, is MEDIUM (see check_known_vulnerabilities).
SEVERITY_FROM_CISCO = {
    "CRITICAL": Severity.HIGH,
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
}

# Parts of "Last reload reason" (compared in lower case) that mean the reload was not on purpose,
# by severity. Listed from LOW to HIGH: check_reload_reason goes through them in this order, so a reason
# that matches more than one level ends at the highest (e.g. "Hardware Error" matches "error" and "hardware error").
RELOAD_REASON_WORDS = {
    # Outside the device, or a failover that worked: worth knowing, rarely urgent
    Severity.LOW: ("power failure", "power loss", "heartbeat", "incompatib"),
    # Software crash: a bug, or a denial-of-service attack (many Cisco advisories are crash bugs)
    Severity.MEDIUM: (
        "crash",
        "exception",
        "panic",
        "watchdog",
        "abort",
        "sigsegv",
        "sigabrt",
        "critical process",
        "cpu hog",
        "core file",
        "memory allocation",
        "spurious memory",
        "illegal instruction",
        "error",
        "unit failure",
    ),
    # Failing hardware (it will happen again), and a break on the console (first step of password recovery)
    Severity.HIGH: (
        "hardware error",
        "catastrophic",
        "parity",
        "ecc",
        "asic",
        "thermal",
        "over-temperature",
        "fan failure",
        "break",
    ),
}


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


def check_software_age(host_ip: str, facts: ParseShowVersion, now: datetime) -> list[Finding]:
    """Old software misses fixes, also for vulnerabilities that aren't in Cisco's advisories (e.g. releases
    past their end of life). Judged by when the IOS image was compiled ("Compiled ..." in show version).

    now is passed in (run_rules gives datetime.now()), so tests can use a fixed date. Older than 1 year is LOW,
    2 years MEDIUM, 3 years HIGH. An unknown date, or one after now (a wrong clock), gives no finding."""
    if facts.compiled is None:
        return []
    days = (now - facts.compiled).days  # datetime - datetime is a timedelta; negative if compiled is after now
    # From the highest limit down: the first that is passed decides the severity
    if days > SOFTWARE_AGE_HIGH_DAYS:
        severity = Severity.HIGH
    elif days > SOFTWARE_AGE_MEDIUM_DAYS:
        severity = Severity.MEDIUM
    elif days > SOFTWARE_AGE_LOW_DAYS:
        severity = Severity.LOW
    else:
        return []
    version = facts.version if facts.version is not None else "(unknown version)"
    return [
        Finding(
            rule="software-age",
            host_ip=host_ip,
            severity=severity,
            problem=f"IOS {version} was compiled on {facts.compiled:%Y-%m-%d}, {days} days ago: old software "
            "misses fixes, also for problems Cisco no longer publishes advisories for.",
            fix="Check Cisco's end-of-life notices for this release, and upgrade to a current recommended release "
            "in a maintenance window.",
            origin_command="show version",
        )
    ]


def check_password_recovery(host_ip: str, facts: ParseShowVersion) -> list[Finding]:
    """Password recovery enabled: anyone at the console who can power-cycle the device can break into ROMMON,
    skip the startup configuration and take the device over. Only Catalyst switches print it in show version.

    Takes output from show version command. Enabled is one MEDIUM finding (decided by me). Disabled, or
    unknown (None: the line isn't printed), gives no finding."""
    if facts.password_recovery is not True:  # False or None: nothing to report
        return []
    return [
        Finding(
            rule="password-recovery",
            host_ip=host_ip,
            severity=Severity.MEDIUM,
            problem="Password recovery is enabled: anyone with console access who can power-cycle the device can "
            "break into ROMMON, skip the startup configuration and take the device over.",
            fix="First make sure a current backup of the configuration exists: with password recovery disabled, "
            "a recovery erases the startup configuration.\n"
            "configure terminal\n"
            " no service password-recovery\n"
            "end\n"
            "copy running-config startup-config",
            origin_command="show version",
        )
    ]


def check_reload_reason(host_ip: str, facts: ParseShowVersion) -> list[Finding]:
    """A reload that was not on purpose: a crash, failing hardware, a power or cooling problem, a failed stack
    member, or a break on the console.

    Takes output from show version command. The severity is the highest level in RELOAD_REASON_WORDS with a
    word that is part of the reason (any case). Normal reasons ("Reload Command", "power-on"), "Unknown reason"
    and an unknown reason (None: the line isn't printed) give no finding."""
    if facts.last_reload_reason is None:
        return []
    reason = facts.last_reload_reason.lower()
    severity = None
    for level in RELOAD_REASON_WORDS:  # a dict keeps the order it was written in: LOW, MEDIUM, HIGH
        for word in RELOAD_REASON_WORDS[level]:
            if word in reason:  # in on two strings: is word a part of reason
                severity = level  # a later (higher) level overwrites an earlier one
    if severity is None:
        return []
    return [
        Finding(
            rule="reload-reason",
            host_ip=host_ip,
            severity=severity,
            problem=f'The device\'s last reload was not on purpose: "{facts.last_reload_reason}". It can be a '
            "software bug, a hardware fault, a power or cooling problem, a failed stack member, or a "
            "denial-of-service attack.",
            fix="Look for a crashinfo file (dir crashinfo: or dir flash:) and check the log from before the reload. "
            "Check power, fans and temperature with show environment. A software crash: compare the reason with "
            "Cisco's advisories and bug search for this IOS version. A break on the console: find out who had "
            "console access, it is the first step of password recovery.",
            origin_command="show version",
        )
    ]


def check_known_vulnerabilities(host_ip: str, facts: ParseShowVersion, advisories: list[Advisory]) -> list[Finding]:
    """One finding for every Cisco advisory that lists the device's exact IOS version.

    Takes output from show version command, and the advisories from load_index. Only families whose name
    contains "IOS" and not "XR" are compared ("IOS", "Cisco IOS XE Software"): netaudit talks to IOS and
    IOS XE, and another product could use the same version text. The match is exact: "16.9.1" is not "16.9.10".
    Only the version is compared, not Cisco's other conditions (model, enabled features): the finding says so.
    An unknown version gives no finding."""
    if facts.version is None:
        return []
    findings = []
    for advisory in advisories:
        affected = False
        for family in advisory.affected:
            is_ios_family = "IOS" in family and "XR" not in family
            # in on a list compares whole items, never the start of one
            if is_ios_family and facts.version in advisory.affected[family]:
                affected = True  # one finding per advisory, even if two families list the version
        if not affected:
            continue

        if advisory.severity in SEVERITY_FROM_CISCO:
            severity = SEVERITY_FROM_CISCO[advisory.severity]
        else:  # no CVSS score in the advisory
            severity = Severity.MEDIUM
        if advisory.cves:
            cves = ", ".join(advisory.cves)  # e.g. "CVE-2026-20004, CVE-2026-20005"
        else:
            cves = "no CVE listed"
        if advisory.cvss is not None:
            score = f"CVSS {advisory.cvss} {advisory.severity}"
        else:
            score = "no CVSS score"
        fix_lines = []
        if advisory.conditions is not None:
            fix_lines.append("\nCHECK WHETHER THE VULNERABILITY APPLIES TO THIS DEVICE:")
            for line in advisory.conditions.splitlines():
                fix_lines.append("  " + line)
        fix_lines.append(
            "If it applies: upgrade to a release Cisco lists as fixed (Cisco Software Checker), or apply the "
            f"workaround in the advisory: {advisory.url}"
        )
        findings.append(
            Finding(
                rule="known-vulnerability",
                host_ip=host_ip,
                severity=severity,
                problem=f"IOS version {facts.version} is listed as affected by Cisco advisory {advisory.id}: "
                f"{advisory.title} ({cves}, {score}). Cisco's conditions (model, enabled features) were not "
                "checked: the device may not be affected.",
                fix="\n".join(fix_lines),
                origin_command="show version",
            )
        )
    return findings


def run_rules(
    host_ip: str, outputs: dict[str, str], advisories: list[Advisory] | None, now: datetime
) -> list[Finding]:
    """Parse one host's outputs and run every rule that has the facts it needs. Returns all the findings.
    Runs all the rule check functions
    outputs maps a command to the device's raw output; failed commands must already be left out.
    advisories comes from load_index, loaded once by the caller for all hosts. None = no advisory data
    downloaded yet: then check_known_vulnerabilities doesn't run.
    now is the time rules compare dates with (StaticScan.check gives datetime.now(), tests a fixed one)."""
    findings = []
    if "show version" in outputs: # All rules that need show version.
        facts = ParseShowVersion(outputs["show version"])
        findings.extend(check_config_register(host_ip, facts))
        findings.extend(check_uptime(host_ip, facts))
        findings.extend(check_software_age(host_ip, facts, now))
        findings.extend(check_password_recovery(host_ip, facts))
        findings.extend(check_reload_reason(host_ip, facts))
        if advisories is not None:
            findings.extend(check_known_vulnerabilities(host_ip, facts, advisories))
    return findings
