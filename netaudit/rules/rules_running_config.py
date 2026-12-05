"""Rules that read show running-config: each one takes the parsed config of one host and returns the
problems it finds, as a list of Findings. An empty list means the rule found nothing."""

from netaudit.findings import Finding, Severity
from netaudit.parsers import ParseShowRunningConfig


def check_bpdu_guard_enabled(host_ip: str, facts: ParseShowRunningConfig) -> list[Finding]:
    """BPDU guard on access ports: a port with it shuts down (err-disabled) when a BPDU arrives, so a switch
    plugged into a desk port can't join the spanning tree or become its root.

    Takes the parsed show running-config. Every interface with "switchport mode access" but without
    "spanning-tree bpduguard enable" is one MEDIUM finding. Trunks and ports with no mode line (DTP) are
    left out. Known limit: the global "spanning-tree portfast bpduguard default" also protects PortFast
    ports, and it isn't checked yet, so such ports are still reported."""
    findings = []
    for section in facts.sections:
        if section.lower().startswith("interface"):
            interface_name = section.split()[1]  # Get the interface name
            lines = facts.sections[section]
            if "switchport mode access" in lines:
                if "spanning-tree bpduguard enable" not in lines:
                    findings.append(
                        Finding(
                            rule="bpdu-guard",
                            host_ip=host_ip,
                            severity=Severity.MEDIUM,
                            problem=f"BPDU Guard is not enabled on access port {interface_name}.",
                            fix=f"Enable BPDU Guard on the interface {interface_name} by running the following commands:\n"
                                 f"configure terminal\n"
                                 f"interface {interface_name}\n"
                                 f" spanning-tree bpduguard enable\n"
                                 f"end\n"
                                 f"copy running-config startup-config",
                            origin_command="show running-config",
                        )
                    )
    return findings
