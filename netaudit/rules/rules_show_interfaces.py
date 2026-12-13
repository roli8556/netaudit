"""Rules that read show interfaces: each one takes the parsed interfaces of one host and returns the problems it
finds, as a list of Findings. An empty list means the rule found nothing.

Interface names are long, as the command prints them ("Ethernet0/1")."""

from netaudit.findings import Finding, Severity
from netaudit.parsers import ParseShowInterfaces


def check_unused_port_not_shutdown(host_ip: str, facts: ParseShowInterfaces) -> list[Finding]:
    """Ports with nothing connected that aren't shut down: anyone who plugs a cable in gets a working port.

    One MEDIUM finding per interface whose state in brackets is "notconnect" (status down, not administratively
    down). Everything else gives no finding: connected, shut down ("disabled"), err-disabled (shut by a
    protection: a different problem), and interfaces without a state in brackets (SVIs, loopbacks). A trunk
    or uplink that is down looks the same, so the fix says to check that first."""
    findings = []
    for name in facts.interfaces:
        interface = facts.interfaces[name]
        if interface.port_state != "notconnect":
            continue
        findings.append(
            Finding(
                rule="unused-port-not-shutdown",
                host_ip=host_ip,
                severity=Severity.MEDIUM,
                problem=(
                    f"Port {name} has nothing connected but isn't shut down: anyone who plugs a cable in gets "
                    "a working port."
                ),
                fix=(
                    "If a device should be connected here, this is a link problem (cable, far end), not an "
                    "unused port. Otherwise:\n"
                    f"configure terminal\ninterface {name}\n shutdown\nend\n"
                    "copy running-config startup-config"
                ),
                where=name,
                origin_command="show interfaces",
            )
        )
    return findings
