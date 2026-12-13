"""Rules that read show interfaces switchport: each one takes the parsed ports of one host and returns the
problems it finds, as a list of Findings. An empty list means the rule found nothing.

Port names are short, as the command prints them ("Et0/1"); IOS accepts them in "interface Et0/1"."""

from netaudit.findings import Finding, Severity
from netaudit.parsers import ParseShowInterfacesSwitchport

# Administrative modes in which the port negotiates its mode with DTP: a neighbor can make it a trunk
DTP_DYNAMIC_MODES = ("dynamic auto", "dynamic desirable")


def check_dtp(host_ip: str, facts: ParseShowInterfacesSwitchport) -> list[Finding]:
    """Ports that negotiate trunking with DTP, judged by their Administrative Mode (what is configured, not
    what was negotiated).

    dynamic auto or dynamic desirable: one MEDIUM finding (switch spoofing: anything plugged in can ask for a
    trunk and reach every VLAN). A trunk with "Negotiation of Trunking: On": one LOW finding (it still sends
    DTP frames, which advertise the VTP domain). Anything else, a routed port ("Switchport: Disabled") and a
    port without an Administrative Mode line: no finding. The fix depends on the Operational Mode: a port
    working as a trunk is made a static trunk, any other an access port."""
    findings = []
    for port in facts.ports:
        fields = facts.ports[port]
        if "Switchport" in fields and fields["Switchport"] == "Disabled":
            continue  # a routed port: no DTP
        if "Administrative Mode" not in fields:
            continue  # the mode isn't printed: nothing to judge
        mode = fields["Administrative Mode"]
        # "trunk", or e.g. "trunk (member of bundle Po1)" on an EtherChannel member
        working_as_trunk = "Operational Mode" in fields and fields["Operational Mode"].startswith("trunk")
        negotiating = "Negotiation of Trunking" in fields and fields["Negotiation of Trunking"] == "On"
        trunk_commands = f"configure terminal\ninterface {port}\n switchport mode trunk\n switchport nonegotiate\nend\n"
        access_commands = f"configure terminal\ninterface {port}\n switchport mode access\nend\n"
        if mode in DTP_DYNAMIC_MODES:
            severity = Severity.MEDIUM
            problem = (
                f"Port {port} is in {mode} mode: anything plugged in can negotiate a trunk with DTP (switch "
                "spoofing) and reach every VLAN."
            )
            if working_as_trunk:
                fix = (
                    "It is working as a trunk: make it a static trunk. Configure the other end the same way "
                    "first, or the link drops.\n" + trunk_commands + "copy running-config startup-config"
                )
            else:
                fix = (
                    "If it should be a trunk (a link to another switch), configure both ends with switchport "
                    "mode trunk and switchport nonegotiate. Otherwise make it an access port (that turns DTP "
                    "off too):\n" + access_commands + "copy running-config startup-config"
                )
        elif mode == "trunk" and negotiating:
            severity = Severity.LOW
            problem = (
                f"Trunk {port} still negotiates with DTP: it sends DTP frames, which advertise the VTP domain, "
                "although it is a trunk anyway."
            )
            fix = (
                "Configure the other end as a static trunk too, then:\n"
                f"configure terminal\ninterface {port}\n switchport nonegotiate\nend\n"
                "copy running-config startup-config"
            )
        else:
            continue  # access, private VLAN, or a trunk that doesn't negotiate: no finding
        findings.append(
            Finding(
                rule="dtp",
                host_ip=host_ip,
                severity=severity,
                problem=problem,
                fix=fix,
                where=port,
                origin_command="show interfaces switchport",
            )
        )
    return findings


def check_native_vlan(host_ip: str, facts: ParseShowInterfacesSwitchport) -> list[Finding]:
    """Trunks whose native VLAN is VLAN 1: its frames cross the trunk untagged, so a double-tagged frame from an
    access port in VLAN 1 can hop into another VLAN, and VLAN 1 also carries the switches' own control traffic.

    Only ports configured as trunks (Administrative Mode "trunk", even while the link is down): an access port
    prints a native VLAN too, but it means nothing there. One MEDIUM finding per trunk with native VLAN 1. No
    finding when "Administrative Native VLAN tagging" is enabled (the native VLAN is tagged, so double tagging
    doesn't work), or when the native VLAN line is missing or isn't a number."""
    findings = []
    for port in facts.ports:
        fields = facts.ports[port]
        if "Administrative Mode" not in fields or fields["Administrative Mode"] != "trunk":
            continue  # not configured as a trunk
        if "Trunking Native Mode VLAN" not in fields:
            continue  # nothing to judge
        words = fields["Trunking Native Mode VLAN"].split()  # "1 (default)" -> ["1", "(default)"]
        if len(words) == 0 or words[0] != "1":
            continue  # another native VLAN, or nothing printed: no finding
        if "Administrative Native VLAN tagging" in fields and fields["Administrative Native VLAN tagging"] == "enabled":
            continue  # the native VLAN is tagged too: double tagging doesn't work
        findings.append(
            Finding(
                rule="native-vlan-1",
                host_ip=host_ip,
                severity=Severity.MEDIUM,
                problem=(
                    f"Trunk {port} has native VLAN 1: its frames cross the trunk untagged, so a double-tagged "
                    "frame from an access port in VLAN 1 can hop into another VLAN."
                ),
                fix=(
                    "Use a VLAN that no access port is in, and change both ends of the link in the same step: a "
                    "native VLAN mismatch makes spanning tree block the VLANs on the link.\n"
                    "configure terminal\n"
                    "vlan <unused VLAN>\n name NATIVE-UNUSED\nexit\n"
                    f"interface {port}\n switchport trunk native vlan <unused VLAN>\nend\n"
                    "copy running-config startup-config"
                ),
                where=port,
                origin_command="show interfaces switchport",
            )
        )
    return findings
