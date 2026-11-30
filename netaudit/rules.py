"""Rules: each one takes parsed facts from one host and returns the problems it finds, as a list of Findings.

A rule never connects, parses or prints. An empty list means the rule found nothing."""

from netaudit.findings import Finding, Severity
from netaudit.parsers import ParseShowVersion


def check_config_register(host_ip: str, facts: ParseShowVersion) -> list[Finding]:
    """Config register 0x2142 means the device ignores its startup config at boot (password recovery mode).
    Takes output from show version command.
    Returns a HIGH finding if the register is 0x2142 now, and one if it will be 0x2142 at the next reload.
    Other values (0x2102, 0x0 on IOL) and an unknown register are not a problem here."""
    findings = []
    # None (unknown) is never equal to "0x2142", so it gives no finding. lower(): the device could write 0X2142
    if facts.config_register is not None and facts.config_register.lower() == "0x2142":
        findings.append(
            Finding(
                rule="config-register",
                host_ip=host_ip,
                severity=Severity.HIGH,
                problem="The configuration register is 0x2142: the device skips its startup configuration at boot "
                "(password recovery). Anyone at the console gets a device with no passwords.",
                fix="configure terminal\n config-register 0x2102\nend\ncopy running-config startup-config\n"
                "(the new value takes effect at the next reload)",
                origin_command="show version",
            )
        )
    if facts.next_config_register is not None and facts.next_config_register.lower() == "0x2142":
        findings.append(
            Finding(
                rule="config-register",
                host_ip=host_ip,
                severity=Severity.HIGH,
                problem="The configuration register will be 0x2142 at the next reload: the device will then skip "
                "its startup configuration (password recovery). Someone may have set this on purpose.",
                fix="configure terminal\n config-register 0x2102\nend\n"
                "(set it back before the device reloads; show version should no longer say 'will be 0x2142')",
                origin_command="show version",
            )
        )
    return findings


def run_rules(host_ip: str, outputs: dict[str, str]) -> list[Finding]:
    """Parse one host's outputs and run every rule that has the facts it needs. Returns all the findings.
    Runs all the rule check functions
    outputs maps a command to the device's raw output; failed commands must already be left out."""
    findings = []
    if "show version" in outputs: # All rules that need show version.
        facts = ParseShowVersion(outputs["show version"])
        findings.extend(check_config_register(host_ip, facts))
    return findings
