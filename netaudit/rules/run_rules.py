"""run_rules: parses one host's outputs and runs every rule that has the facts it needs."""

from datetime import datetime

from netaudit.advisories import Advisory
from netaudit.findings import Finding
from netaudit.parsers import (
    ParseShowCdpNeighborsDetail,
    ParseShowInterfaces,
    ParseShowInterfacesSwitchport,
    ParseShowRunningConfig,
    ParseShowSpanningTree,
    ParseShowVersion,
    ParseShowVlan,
    ParseShowPrivilege,
    ParseShowVtpStatus,
)
from netaudit.rules.rules_show_version import (
    check_config_register,
    check_known_vulnerabilities,
    check_password_recovery,
    check_reload_reason,
    check_software_age,
    check_uptime,
)
from netaudit.rules.rules_interfaces_switchport import check_access_vlan, check_dtp, check_native_vlan
from netaudit.rules.rules_show_interfaces import check_unused_port_not_shutdown
from netaudit.rules.rules_running_config import (
    check_cdp_on_access_ports,
    check_running_config_complete,
    run_running_config_rules,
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
    # One block per command: a rule only runs when its command's output is really there. Never
    # outputs.get(command, ""): a missing command would give empty facts, the rules would find nothing,
    # and the host would look clean although it was never checked.
    if "show version" in outputs:
        show_version_facts = ParseShowVersion(outputs["show version"])
        findings.extend(check_config_register(host_ip, show_version_facts))
        findings.extend(check_uptime(host_ip, show_version_facts))
        findings.extend(check_software_age(host_ip, show_version_facts, now))
        findings.extend(check_password_recovery(host_ip, show_version_facts))
        findings.extend(check_reload_reason(host_ip, show_version_facts))
        if advisories is not None:
            findings.extend(check_known_vulnerabilities(host_ip, show_version_facts, advisories))
    # Before the running-config: its guard needs the level. The scan's own show privilege, not
    # Host.privilege_level, so an old scan is judged by what it collected then.
    privilege_level = None  # unknown until show privilege says otherwise
    if "show privilege" in outputs:
        privilege_level = ParseShowPrivilege(outputs["show privilege"]).level
    # Before the running-config too: the CDP rule needs to know what is connected to each port
    show_cdp_neighbors_detail_facts = None  # unknown until show cdp neighbors detail says otherwise
    if "show cdp neighbors detail" in outputs:
        show_cdp_neighbors_detail_facts = ParseShowCdpNeighborsDetail(outputs["show cdp neighbors detail"])
    if "show running-config" in outputs:
        running_config_facts = ParseShowRunningConfig(outputs["show running-config"])
        # The guard first, then every running-config rule only if the config is complete
        findings.extend(run_running_config_rules(host_ip, running_config_facts, privilege_level))
        # Rules that read the running-config AND another command: here, where every command's facts are, and
        # behind the same guard. Its finding is already in findings: this only asks whether there was one.
        if check_running_config_complete(host_ip, running_config_facts, privilege_level) == []:
            findings.extend(
                check_cdp_on_access_ports(host_ip, running_config_facts, show_cdp_neighbors_detail_facts)
            )
    if "show interfaces switchport" in outputs:
        show_interfaces_switchport_facts = ParseShowInterfacesSwitchport(outputs["show interfaces switchport"])
        findings.extend(check_dtp(host_ip, show_interfaces_switchport_facts))
        findings.extend(check_native_vlan(host_ip, show_interfaces_switchport_facts))
        findings.extend(check_access_vlan(host_ip, show_interfaces_switchport_facts))
    if "show interfaces" in outputs:
        show_interfaces_facts = ParseShowInterfaces(outputs["show interfaces"])
        findings.extend(check_unused_port_not_shutdown(host_ip, show_interfaces_facts))
    if "show vlan" in outputs:
        show_vlan_facts = ParseShowVlan(outputs["show vlan"])
        # No rules on it yet: the unused ports rule comes here (with show interfaces).
    if "show spanning-tree" in outputs:
        show_spanning_tree_facts = ParseShowSpanningTree(outputs["show spanning-tree"])
        # No rules on it yet.
    if "show vtp status" in outputs:
        show_vtp_status_facts = ParseShowVtpStatus(outputs["show vtp status"])
        # No rules on it yet.
    return findings
