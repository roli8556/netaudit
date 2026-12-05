"""run_rules: parses one host's outputs and runs every rule that has the facts it needs."""

from datetime import datetime

from netaudit.advisories import Advisory
from netaudit.findings import Finding
from netaudit.parsers import ParseShowRunningConfig, ParseShowVersion, ParseShowInterfacesSwitchport
from netaudit.rules.rules_show_version import (
    check_config_register,
    check_known_vulnerabilities,
    check_password_recovery,
    check_reload_reason,
    check_software_age,
    check_uptime,
)
from netaudit.rules.rules_running_config import (
    check_bpdu_guard_enabled
)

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
        show_version_facts = ParseShowVersion(outputs["show version"])
        running_config_facts = ParseShowRunningConfig(outputs.get("show running-config", ""))
        show_interfaces_switchport_facts = ParseShowInterfacesSwitchport(outputs.get("show interfaces switchport", ""))
        
        findings.extend(check_config_register(host_ip, show_version_facts))
        findings.extend(check_uptime(host_ip, show_version_facts))
        findings.extend(check_software_age(host_ip, show_version_facts, now))
        findings.extend(check_password_recovery(host_ip, show_version_facts))
        findings.extend(check_reload_reason(host_ip, show_version_facts))
        findings.extend(check_bpdu_guard_enabled(host_ip, running_config_facts))
        if advisories is not None:
            findings.extend(check_known_vulnerabilities(host_ip, show_version_facts, advisories))
    return findings
