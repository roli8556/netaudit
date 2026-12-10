"""Rules that read show running-config: each one takes the parsed config of one host and returns the
problems it finds, as a list of Findings. An empty list means the rule found nothing."""

from netaudit.findings import Finding, Severity
from netaudit.parsers import ParseShowRunningConfig


def check_bpdu_guard_enabled(host_ip: str, facts: ParseShowRunningConfig) -> list[Finding]:
    """BPDU guard on access ports: a port with it shuts down (err-disabled) when a BPDU arrives, so a switch
    plugged into a desk port can't join the spanning tree or become its root.

    Takes the parsed show running-config. Every interface with "switchport mode access" that isn't protected
    is one MEDIUM finding. Trunks and ports with no mode line (DTP) are left out. A port is protected by
    its own "spanning-tree bpduguard enable", or by the global "spanning-tree portfast bpduguard default"
    when the port has PortFast: its own "spanning-tree portfast" or the global "spanning-tree portfast
    default". Newer IOS writes them with "edge" ("portfast edge", "portfast edge default", "portfast edge
    bpduguard default"). A port's "spanning-tree bpduguard disable" or "spanning-tree portfast disable"
    turns the global setting off on that port (not verified on a device)."""
    # The global lines are top-level lines without indented lines, so they are keys of sections
    global_bpduguard = (
        "spanning-tree portfast bpduguard default" in facts.sections
        or "spanning-tree portfast edge bpduguard default" in facts.sections
    )
    global_portfast = (
        "spanning-tree portfast default" in facts.sections
        or "spanning-tree portfast edge default" in facts.sections
    )
    findings = []
    for section in facts.sections:
        if section.lower().startswith("interface"):
            interface_name = section.split()[1]  # Get the interface name
            lines = facts.sections[section]
            if "switchport mode access" in lines:
                # PortFast: the port's own line, or the global default, unless the port turns it off
                has_portfast = (
                    "spanning-tree portfast" in lines or "spanning-tree portfast edge" in lines or global_portfast
                ) and "spanning-tree portfast disable" not in lines
                # Protected by the global BPDU guard: needs PortFast, unless the port turns BPDU guard off
                global_protects = (
                    global_bpduguard and has_portfast and "spanning-tree bpduguard disable" not in lines
                )
                if "spanning-tree bpduguard enable" not in lines and not global_protects:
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


def check_running_config_complete(
    host_ip: str, facts: ParseShowRunningConfig, privilege_level: int | None
) -> list[Finding]:
    """Whether the running-config can be trusted to be complete. Rules that report a missing line must only
    run when this returns []: on an incomplete config they would report lines that are really there.

    privilege_level is from the same scan's show privilege, None = unknown (not collected, failed or
    refused). Below 15, show running-config leaves out what the user may not configure. Returns one INFO
    finding with the first reason found (privilege before cut-off), so the host doesn't look clean."""
    if privilege_level is None:
        problem = (
            "The privilege level of netaudit's user is unknown (show privilege was not collected, failed or "
            "was refused), so the running-config may be incomplete. Rules that look for missing lines were "
            "not run."
        )
        fix = "Give netaudit's user privilege level 15 on this device, then scan again."
        origin_command = "show privilege"
    elif privilege_level < 15:
        problem = (
            f"netaudit's user has privilege level {privilege_level}: show running-config then leaves out "
            "what that level may not configure. Rules that look for missing lines were not run."
        )
        fix = "Give netaudit's user privilege level 15 on this device, then scan again."
        origin_command = "show privilege"
    elif not facts.complete:
        problem = (
            "The running-config has no 'end' line: the device didn't send the whole config (it may have been "
            "refused, e.g. by command authorization). Rules that look for missing lines were not run."
        )
        fix = "Check that netaudit's user may run show running-config, then scan again."
        origin_command = "show running-config"
    else:
        return []
    return [
        Finding(
            rule="running-config-complete",
            host_ip=host_ip,
            severity=Severity.INFO,
            problem=problem,
            fix=fix,
            origin_command=origin_command,
        )
    ]


def run_running_config_rules(
    host_ip: str, facts: ParseShowRunningConfig, privilege_level: int | None
) -> list[Finding]:
    """Run the guard, then every running-config rule. If the config can't be trusted to be complete,
    returns only the guard's INFO finding: no rule runs. Every new running-config rule is added here,
    below the guard, so it can't run on an incomplete config."""
    problems = check_running_config_complete(host_ip, facts, privilege_level)
    if problems:  # a non-empty list is true
        return problems
    findings = []
    findings.extend(check_bpdu_guard_enabled(host_ip, facts))
    return findings
