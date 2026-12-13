"""Rules that read show running-config: each one takes the parsed config of one host and returns the
problems it finds, as a list of Findings. An empty list means the rule found nothing."""

from netaudit.findings import Finding, Severity
from netaudit.parsers import ParseShowCdpNeighborsDetail, ParseShowRunningConfig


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
                            where=interface_name,
                            origin_command="show running-config",
                        )
                    )
    return findings


# How IOS stored a password (the number before it), and what that means. 8 (PBKDF2) and 9 (scrypt) are fine.
WEAK_PASSWORD_TYPES = {
    "0": (Severity.HIGH, "stores its password in plain text"),
    "7": (Severity.HIGH, "stores its password as type 7, which anyone can turn back into the password"),
    "4": (Severity.HIGH, "stores its password as type 4, a flawed hash Cisco has withdrawn"),
    "5": (Severity.LOW, "stores its password as type 5, an MD5 hash that is fast to crack"),
    "nopassword": (Severity.HIGH, "has no password at all"),
}


def check_weak_password_storage(host_ip: str, facts: ParseShowRunningConfig) -> list[Finding]:
    """Passwords stored in a weak way: plain text, type 7, 4 or 5, or a user without a password.

    Looks at enable password/secret, username lines and the password lines under line con/vty/aux. One
    finding per stored password, severity from WEAK_PASSWORD_TYPES. Never puts the password or hash in a
    finding: only where it is and its type."""
    # 1. Find every stored password: (where, the words after its keyword, the fix). None = "nopassword".
    #    "username auditor privilege 15 secret 9 $9$..." -> ("username auditor", ["9", "$9$..."], fix)
    stored = []
    for section in facts.sections:
        words = section.split()
        if words[0] == "enable" and len(words) >= 2 and words[1] in ("password", "secret"):
            fix = "configure terminal\n enable algorithm-type scrypt secret <new password>\n"
            if words[1] == "password":
                fix += " no enable password\n"
            stored.append(("enable", words[2:], fix + "end\ncopy running-config startup-config"))
        elif words[0] == "username" and len(words) >= 3:
            privilege = ""
            for index in range(2, len(words)):
                if words[index] == "privilege" and index + 1 < len(words):
                    privilege = f" privilege {words[index + 1]}"  # kept in the fix, or the user may lose it
                if words[index] in ("password", "secret", "nopassword"):
                    fix = ""
                    if words[index] == "password":
                        # Not verified on a device: older IOS may refuse a secret for a user with a password
                        fix = (
                            f"If IOS refuses because the user has a password, remove the user first (no username "
                            f"{words[1]}) from another user's session.\n"
                        )
                    fix += (
                        f"configure terminal\n username {words[1]}{privilege} algorithm-type scrypt secret "
                        "<new password>\nend\ncopy running-config startup-config"
                    )
                    if words[index] == "nopassword":
                        stored.append((f"username {words[1]}", None, fix))
                    else:
                        stored.append((f"username {words[1]}", words[index + 1 :], fix))
                    break  # the rest of the line is the password itself
        elif words[0] == "line":
            for line in facts.sections[section]:
                line_words = line.split()
                if line_words[0] == "password":
                    fix = (
                        "First make sure a local user with a type 9 secret exists, or this line locks you out.\n"
                        f"configure terminal\n{section}\n login local\n no password\nend\n"
                        "copy running-config startup-config"
                    )
                    stored.append((section, line_words[1:], fix))
    # 2. Judge each one by its type
    findings = []
    for where, after, fix in stored:
        if after is None:
            password_type = "nopassword"
        else:
            if len(after) >= 2 and after[0] == "level":  # "enable secret level 15 5 ...": the level first
                after = after[2:]
            if len(after) == 0:
                continue  # nothing after the keyword: not a stored password
            if len(after) >= 2 and after[0].isdigit():  # a number, then the password or hash: the type
                password_type = after[0]
            else:
                password_type = "0"  # only the password itself: plain text
        if password_type not in WEAK_PASSWORD_TYPES:
            continue  # 8 or 9: stored well
        severity, description = WEAK_PASSWORD_TYPES[password_type]
        findings.append(
            Finding(
                rule="weak-password-storage",
                host_ip=host_ip,
                severity=severity,
                problem=f"{where} {description}.",
                fix=fix,
                where=where,
                origin_command="show running-config",
            )
        )
    return findings


def check_vty_telnet(host_ip: str, section: str, lines: list[str]) -> list[Finding]:
    """One "line vty ..." section that accepts Telnet, which sends logins and commands in plain text.

    Called by check_lines for every vty section. "transport input" with telnet or all is one HIGH finding.
    ssh or none: no finding. No transport input line: one INFO finding, because the default differs between
    IOS versions and the running-config doesn't show it."""
    protocols = None  # the words after "transport input", None = the section has no such line
    for line in lines:
        if line.startswith("transport input "):
            protocols = line.split()[2:]  # "transport input telnet ssh" -> ["telnet", "ssh"]
    fix = (
        "netaudit logged in over SSH, so SSH works on this device.\n"
        f"configure terminal\n{section}\n transport input ssh\nend\n"
        "copy running-config startup-config"
    )
    if protocols is None:
        severity = Severity.INFO
        problem = (
            f"{section} has no transport input line: which protocols it accepts depends on the IOS "
            "version's default. Set it explicitly."
        )
    elif "telnet" in protocols or "all" in protocols:
        severity = Severity.HIGH
        problem = f"{section} accepts Telnet, which sends usernames, passwords and commands in plain text."
    else:
        return []  # ssh or none: no finding
    return [
        Finding(
            rule="vty-telnet",
            host_ip=host_ip,
            severity=severity,
            problem=problem,
            fix=fix,
            where=section,
            origin_command="show running-config",
        )
    ]


def get_defined_acls(facts: ParseShowRunningConfig) -> set[str]:
    """The name or number of every IPv4 ACL defined in the config: numbered ones as
    "access-list 10 permit ...", named ones as "ip access-list standard NAME" or "ip access-list extended NAME".
    Used by the rules that check whether a line's ACL exists (vty access-class, SNMP community)."""
    acls = set()
    for section in facts.sections:
        words = section.split()
        if words[0] == "access-list" and len(words) >= 2:
            acls.add(words[1])
        if len(words) >= 4 and words[0] == "ip" and words[1] == "access-list" and words[2] in ("standard", "extended"):
            acls.add(words[3])
    return acls


def check_vty_access_class(
    host_ip: str, section: str, lines: list[str], defined_acls: set[str]
) -> list[Finding]:
    """One "line vty ..." section that any address can log in to: no "access-class <acl> in", or one that
    names an ACL not defined in the config (then IOS probably permits everyone: not verified on a device).

    Called by check_lines for every vty section, with get_defined_acls's set (made once for all sections).
    One MEDIUM finding. A section with "transport input none" is left out: nobody can log in there. Only the
    "in" direction counts, and only IPv4 ("ipv6 access-class" doesn't restrict IPv4 logins)."""
    if "transport input none" in lines:
        return []  # no remote login on these lines at all
    acl = None  # the ACL of "access-class <acl> in", None = the section has none
    for line in lines:
        words = line.split()
        if len(words) >= 3 and words[0] == "access-class" and words[2] == "in":
            acl = words[1]
    if acl is None:
        problem = f"{section} has no access-class: any address that can reach the device can try to log in."
    elif acl in defined_acls:
        return []  # restricted by an ACL that exists: no finding
    else:
        problem = f"{section} uses access-class {acl}, but ACL {acl} isn't defined: any address can try to log in."
    return [
        Finding(
            rule="vty-access-class",
            host_ip=host_ip,
            severity=Severity.MEDIUM,
            problem=problem,
            fix=(
                "Permit only the addresses you manage from, or you lock yourself out (netaudit's too).\n"
                "configure terminal\n"
                "ip access-list standard MGMT-ACCESS\n permit <management network> <wildcard mask>\nexit\n"
                f"{section}\n access-class MGMT-ACCESS in\nend\n"
                "copy running-config startup-config"
            ),
            where=section,
            origin_command="show running-config",
        )
    ]


# The two web servers IOS can run: the config line that turns each on, its severity when on, and why.
HTTP_SERVERS = (
    ("ip http server", Severity.HIGH,
     "the web server over plain HTTP: logins and everything else cross the network unencrypted"),
    ("ip http secure-server", Severity.MEDIUM,
     "the web server over HTTPS: encrypted, but a web management interface someone can attack"),
)


def check_http_server(host_ip: str, facts: ParseShowRunningConfig) -> list[Finding]:
    """The device's web servers (HTTP and HTTPS), each checked on its own.

    "ip http server" in the config is one HIGH finding, "ip http secure-server" one MEDIUM. A printed
    "no ..." line: no finding. Neither line: one INFO finding, because the default differs by platform and
    version (on for some Catalyst models, off in others) and the running-config doesn't show defaults."""
    findings = []
    for command, severity_when_on, description in HTTP_SERVERS:
        if command in facts.sections:  # exact top-level line, so "ip http server" never matches secure-server
            severity = severity_when_on
            problem = f"The device runs {description}."
            fix = (
                "First check that nothing uses the web UI (RESTCONF needs ip http secure-server).\n"
                f"configure terminal\nno {command}\nend\n"
                "copy running-config startup-config"
            )
        elif "no " + command in facts.sections:
            continue  # turned off, and the config says so: no finding
        else:
            severity = Severity.INFO
            problem = (
                f"Neither '{command}' nor 'no {command}' is in the config: whether it runs depends on the "
                "platform's and IOS version's default."
            )
            fix = (
                "Check with show ip http server status. If it isn't needed, turn it off explicitly:\n"
                f"configure terminal\nno {command}\nend\n"
                "copy running-config startup-config"
            )
        findings.append(
            Finding(
                rule="http-server",
                host_ip=host_ip,
                severity=severity,
                problem=problem,
                fix=fix,
                origin_command="show running-config",
            )
        )
    return findings


# Community strings that are defaults or easy to guess, compared in lower case (so "Public" and "PUBLIC" match
# too). What SNMP scanners try first: defaults, common words, keyboard and number runs. Never shown in a finding.
GUESSABLE_COMMUNITIES = (
    # defaults on Cisco and other vendors' devices
    "public", "private", "cisco", "community", "snmp", "snmpd", "default", "manager", "monitor",
    "admin", "administrator", "root", "system", "router", "switch", "network", "write", "read",
    "secret", "security", "test", "guest", "internal", "ilmi", "tivoli", "openview", "mngt",
    # common passwords
    "password", "passw0rd", "p@ssw0rd", "letmein", "welcome", "changeme", "qwerty", "abc123",
    # number runs
    "0", "1", "123", "1234", "12345", "123456", "1234567", "12345678", "123456789", "0000", "1111",
)


def check_snmp_community(host_ip: str, facts: ParseShowRunningConfig) -> list[Finding]:
    """SNMPv1/v2c communities: the string is sent in clear text with every request.

    One finding per "snmp-server community" line, with the worst severity of its problems: RW or a guessable
    string HIGH, RO without a defined IPv4 ACL MEDIUM, RO with one LOW. A line is named by its number in the
    config, never by its string. No community lines: no finding (SNMPv1/v2c is off)."""
    defined_acls = get_defined_acls(facts)
    findings = []
    number = 0  # community lines seen so far: a finding names its line by number, never by the string
    for section in facts.sections:
        words = section.split()
        if len(words) < 3 or words[0] != "snmp-server" or words[1] != "community":
            continue
        number += 1
        community = words[2]  # the secret: only compared below, never put in a finding
        access = "RO"  # the IOS default when the line says neither RO nor RW
        acl = None  # the IPv4 ACL, None = the line has none
        index = 3  # the words after the string
        while index < len(words):
            word = words[index]
            if word == "view" or word == "ipv6":
                index += 2  # skip it and its name: a MIB view, or an IPv6 ACL (doesn't filter IPv4)
                continue
            if word == "RO" or word == "RW":
                access = word
            else:
                acl = word
            index += 1

        guessable = community.lower() in GUESSABLE_COMMUNITIES
        reasons = []
        if access == "RW":
            reasons.append("it gives write access: whoever sees the string can change the configuration")
        if guessable:
            reasons.append("its string is a default or easy to guess")
        if acl is None:
            reasons.append("no ACL limits who can use it")
        elif acl not in defined_acls:
            reasons.append(f"its ACL {acl} isn't defined, so it limits nobody")
        if access == "RW" or guessable:
            severity = Severity.HIGH
        elif reasons:  # only ACL reasons are left here
            severity = Severity.MEDIUM
        else:
            severity = Severity.LOW

        where = f"snmp-server community #{number}"
        problem = f"SNMP community #{number} ({access}) is SNMPv1/v2c: its string crosses the network in clear text"
        if reasons:
            problem += "; " + "; ".join(reasons)
        problem += "."
        if not guessable:
            problem += " netaudit only compares the string with a list of common ones, so it may still be weak."
        findings.append(
            Finding(
                rule="snmp-community",
                host_ip=host_ip,
                severity=severity,
                problem=problem,
                fix=(
                    "Move to SNMPv3 (authenticated and encrypted), limited to your SNMP managers. Set up the "
                    "managers for v3 first, or monitoring stops.\n"
                    "configure terminal\n"
                    "ip access-list standard SNMP-MANAGERS\n permit <SNMP manager address>\nexit\n"
                    "snmp-server group SNMPV3-RO v3 priv access SNMP-MANAGERS\n"
                    "snmp-server user <user> SNMPV3-RO v3 auth sha <auth password> priv aes 128 <priv password>\n"
                    f"no snmp-server community <the string from line #{number}>\n"
                    "end\n"
                    "copy running-config startup-config"
                ),
                where=where,
                origin_command="show running-config",
            )
        )
    return findings


# The longest idle time netaudit accepts on a line, in seconds (decided by me: 5 minutes; IOS's default is 10)
MAX_EXEC_TIMEOUT_SECONDS = 300


def check_exec_timeout(host_ip: str, section: str, lines: list[str]) -> list[Finding]:
    """One console, aux or vty line whose idle sessions stay open too long: a session left logged in can be
    used by whoever reaches it next (the console of an unattended switch, a forgotten SSH window).

    Called by check_lines for every "line con", "line aux" and "line vty" section. One LOW finding: no
    exec-timeout line (IOS's default of 10 minutes, not printed), more than MAX_EXEC_TIMEOUT_SECONDS, or never
    ("exec-timeout 0 0" or "no exec-timeout"). Left out: a line with "no exec" (no session at all) and a vty
    with "transport input none" (no remote login; on the console it only controls reverse telnet, so the
    console is still checked). A value that isn't digits isn't what IOS prints: no finding rather than a crash."""
    if "no exec" in lines:
        return []  # no EXEC session on this line, so nothing to time out
    if section.startswith("line vty") and "transport input none" in lines:
        return []  # nobody can log in remotely on these lines
    timeout_line = None  # the exec-timeout line as printed, None = the section has none
    for line in lines:
        if line.startswith("exec-timeout ") or line == "no exec-timeout":
            timeout_line = line
    if timeout_line is None:
        problem = f"{section} has no exec-timeout line: idle sessions stay open for IOS's default of 10 minutes."
    elif timeout_line == "no exec-timeout":
        problem = f"{section} has 'no exec-timeout': idle sessions never close."
    else:
        words = timeout_line.split()  # "exec-timeout 10 30" -> ["exec-timeout", "10", "30"]
        if len(words) == 2:
            words.append("0")  # "exec-timeout 60": the seconds are left out, so 0
        if len(words) != 3 or not words[1].isdigit() or not words[2].isdigit():
            return []  # not what IOS prints: no finding rather than a crash
        seconds = int(words[1]) * 60 + int(words[2])
        if seconds == 0:
            problem = f"{section} has '{timeout_line}': idle sessions never close."
        elif seconds > MAX_EXEC_TIMEOUT_SECONDS:
            problem = f"{section} has '{timeout_line}': idle sessions stay open longer than 5 minutes."
        else:
            return []  # 5 minutes or less: no finding
    return [
        Finding(
            rule="exec-timeout",
            host_ip=host_ip,
            severity=Severity.LOW,
            problem=problem,
            fix=f"configure terminal\n{section}\n exec-timeout 5 0\nend\ncopy running-config startup-config",
            where=section,
            origin_command="show running-config",
        )
    ]


def check_lines(host_ip: str, facts: ParseShowRunningConfig) -> list[Finding]:
    """Every "line ..." section once: the line checks that apply to its kind of line are called on it.

    vty: vty-telnet, vty-access-class and exec-timeout. con and aux: exec-timeout. Which check applies to which
    line is decided only here; each check only looks at the one section it gets. The weak-password rule also
    reads lines, but not only lines (enable, username), so it runs on its own."""
    defined_acls = get_defined_acls(facts)  # once, for every vty section
    findings = []
    for section in facts.sections:
        if not section.startswith("line "):
            continue
        lines = facts.sections[section]
        if section.startswith("line vty"):
            findings.extend(check_vty_telnet(host_ip, section, lines))
            findings.extend(check_vty_access_class(host_ip, section, lines, defined_acls))
        if section.startswith("line con") or section.startswith("line aux") or section.startswith("line vty"):
            findings.extend(check_exec_timeout(host_ip, section, lines))
    return findings


# CDP capabilities of a neighbor that uses CDP on purpose: other network devices, and IP phones (they learn their
# voice VLAN and power from it). A neighbor with only "Host" (a PC, a printer) doesn't need it.
CDP_NEEDED_CAPABILITIES = ("Router", "Switch", "Phone")


def check_cdp_on_access_ports(
    host_ip: str, facts: ParseShowRunningConfig, cdp_facts: ParseShowCdpNeighborsDetail | None
) -> list[Finding]:
    """Access ports that send CDP: the device's name, model, IOS version and addresses, unauthenticated, to
    whatever is plugged in. One MEDIUM finding per port.

    Reads two commands, so run_rules calls it (not run_running_config_rules), behind the same guard.
    CDP is on by default, globally and per interface, so only the "off" lines are printed: "no cdp run" (no
    finding at all) and the port's "no cdp enable" (no finding for that port). Ports are chosen as in the BPDU
    rule: "switchport mode access" only. cdp_facts is the same scan's show cdp neighbors detail, None = not
    collected or failed. A port where CDP sees a router, switch or phone is left out: CDP is used there. CDP can
    be faked, so a device that claims to be a switch hides its port (accepted: an audit, not a defence)."""
    if "no cdp run" in facts.sections:
        return []  # CDP is off on the whole device
    # Our ports with a neighbor that needs CDP. Both outputs print long names ("Ethernet0/2"), so they match.
    ports_needing_cdp = set()
    if cdp_facts is not None:
        for link in cdp_facts.links:
            for capability in link.remote_capabilities:
                if capability in CDP_NEEDED_CAPABILITIES:
                    ports_needing_cdp.add(link.local_interface)
    findings = []
    for section in facts.sections:
        if not section.startswith("interface "):
            continue
        interface_name = section.split()[1]
        lines = facts.sections[section]
        if "switchport mode access" not in lines or "no cdp enable" in lines:
            continue  # not an access port, or CDP is already off on it
        if interface_name in ports_needing_cdp:
            continue  # a router, switch or phone uses CDP here
        if cdp_facts is None:
            neighbor = (
                "This scan has no CDP neighbors (show cdp neighbors detail missing or failed), so what is "
                "connected is unknown: check before turning CDP off."
            )
        else:
            neighbor = "CDP sees no router, switch or phone on it."
        findings.append(
            Finding(
                rule="cdp-on-access-ports",
                host_ip=host_ip,
                severity=Severity.MEDIUM,
                problem=(
                    f"Access port {interface_name} sends CDP: anyone plugged in learns the device's name, model, "
                    f"IOS version and addresses. {neighbor}"
                ),
                fix=(
                    "If a Cisco IP phone or access point is connected, keep CDP (or move it to LLDP-MED first).\n"
                    f"configure terminal\ninterface {interface_name}\n no cdp enable\nend\n"
                    "copy running-config startup-config"
                ),
                where=interface_name,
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
    findings.extend(check_weak_password_storage(host_ip, facts))
    findings.extend(check_lines(host_ip, facts))
    findings.extend(check_http_server(host_ip, facts))
    findings.extend(check_snmp_community(host_ip, facts))
    return findings
