"""Tests for netaudit/rules/rules_running_config.py. Configs are short pieces of show running-config, as on a
real device, plus the sanitized lab sample."""

from pathlib import Path

import pytest

from netaudit.findings import Finding, Severity
from netaudit.parsers import ParseShowCdpNeighborsDetail, ParseShowRunningConfig
from netaudit.rules.rules_running_config import (
    check_bpdu_guard_enabled,
    check_cdp_on_access_ports,
    check_exec_timeout,
    check_http_server,
    check_lines,
    check_running_config_complete,
    check_snmp_community,
    check_vty_access_class,
    check_vty_telnet,
    check_weak_password_storage,
    get_defined_acls,
    run_running_config_rules,
)

SAMPLES = Path(__file__).parent / "samples"
# Both web servers explicitly off: added to configs that test another rule, so http-server finds nothing
HTTP_OFF = "no ip http server\nno ip http secure-server\n"


def line_section(config: str) -> tuple[str, list[str]]:
    """The first "line ..." section of a config and its lines: what check_lines passes to each line check."""
    facts = ParseShowRunningConfig(config)
    for section in facts.sections:
        if section.startswith("line "):
            return section, facts.sections[section]
    raise ValueError("the config has no line section")


def line_findings(config: str, rule: str) -> list[Finding]:
    """check_lines on a whole config, only the findings of one rule."""
    findings = []
    for finding in check_lines("192.0.2.11", ParseShowRunningConfig(config)):
        if finding.rule == rule:
            findings.append(finding)
    return findings


def test_access_port_without_bpdu_guard_is_a_medium_finding() -> None:
    """One access port without BPDU guard gives one MEDIUM finding with the commands to fix it."""
    config = ParseShowRunningConfig(
        "interface Ethernet0/2\n"
        " switchport access vlan 99\n"
        " switchport mode access\n"
        " switchport nonegotiate\n"
    )
    findings = check_bpdu_guard_enabled("192.0.2.11", config)
    assert len(findings) == 1  # one per port, not one per line after "switchport mode access"
    finding = findings[0]
    assert finding.rule == "bpdu-guard"
    assert finding.host_ip == "192.0.2.11"
    assert finding.severity is Severity.MEDIUM
    assert "Ethernet0/2" in finding.problem
    assert "interface Ethernet0/2\n spanning-tree bpduguard enable\n" in finding.fix
    assert finding.where == "Ethernet0/2"
    assert finding.origin_command == "show running-config"


def test_access_port_with_bpdu_guard_is_no_finding() -> None:
    """The bpduguard line comes after the switchport lines, as the device prints it."""
    config = ParseShowRunningConfig(
        "interface Ethernet0/0\n"
        " switchport access vlan 99\n"
        " switchport mode access\n"
        " spanning-tree bpduguard enable\n"
    )
    assert check_bpdu_guard_enabled("192.0.2.11", config) == []


@pytest.mark.parametrize(
    "interface",
    [
        "interface Ethernet0/1\n switchport trunk encapsulation dot1q\n switchport mode trunk\n",  # a trunk
        "interface Ethernet0/3\n",  # no mode line: DTP decides, not an access port in the config
        "interface Vlan99\n ip address 192.0.2.11 255.255.255.0\n",  # an SVI, not a switch port
    ],
)
def test_ports_that_are_not_access_ports_are_no_finding(interface: str) -> None:
    """Only interfaces with "switchport mode access" are checked."""
    assert check_bpdu_guard_enabled("192.0.2.11", ParseShowRunningConfig(interface)) == []


def test_empty_config_is_no_finding() -> None:
    """No interfaces, nothing to report (and no crash)."""
    assert check_bpdu_guard_enabled("192.0.2.11", ParseShowRunningConfig("")) == []


def test_each_access_port_without_bpdu_guard_is_its_own_finding() -> None:
    """The lab switch has two access ports, Et0/0 and Et0/2, both without BPDU guard."""
    config = ParseShowRunningConfig((SAMPLES / "show_running_config_iol_l2.txt").read_text(encoding="utf-8"))
    findings = check_bpdu_guard_enabled("192.0.2.11", config)
    assert [finding.problem for finding in findings] == [
        "BPDU Guard is not enabled on access port Ethernet0/0.",
        "BPDU Guard is not enabled on access port Ethernet0/2.",
    ]


ACCESS_PORT = "interface Ethernet0/2\n switchport mode access\n"  # an access port, nothing else configured


@pytest.mark.parametrize(
    "global_lines, port_lines, protected",
    [
        # The global BPDU guard default protects a port with its own PortFast, in both spellings
        ("spanning-tree portfast bpduguard default\n", " spanning-tree portfast\n", True),
        ("spanning-tree portfast edge bpduguard default\n", " spanning-tree portfast edge\n", True),
        # ... or with PortFast from the global PortFast default
        ("spanning-tree portfast default\nspanning-tree portfast bpduguard default\n", "", True),
        ("spanning-tree portfast edge default\nspanning-tree portfast edge bpduguard default\n", "", True),
        # The global BPDU guard default doesn't cover a port without PortFast
        ("spanning-tree portfast bpduguard default\n", "", False),
        # Global PortFast alone isn't BPDU guard
        ("spanning-tree portfast default\n", " spanning-tree portfast\n", False),
        # The port turns the global setting off
        ("spanning-tree portfast bpduguard default\n", " spanning-tree portfast\n spanning-tree bpduguard disable\n", False),
        ("spanning-tree portfast default\nspanning-tree portfast bpduguard default\n", " spanning-tree portfast disable\n", False),
        # The port's own BPDU guard line needs nothing global
        ("", " spanning-tree bpduguard enable\n", True),
    ],
)
def test_global_bpdu_guard_default_protects_portfast_ports(global_lines: str, port_lines: str, protected: bool) -> None:
    """A port is protected by its own BPDU guard line, or by the global default when it has PortFast."""
    config = ParseShowRunningConfig(global_lines + ACCESS_PORT + port_lines)
    findings = check_bpdu_guard_enabled("192.0.2.11", config)
    if protected:
        assert findings == []
    else:
        assert [finding.problem for finding in findings] == [
            "BPDU Guard is not enabled on access port Ethernet0/2."
        ]


def test_complete_config_at_level_15_is_no_finding() -> None:
    """The sample, at 15: nothing in the way, so the config rules can run."""
    facts = ParseShowRunningConfig((SAMPLES / "show_running_config_iol_l2.txt").read_text(encoding="utf-8"))
    assert check_running_config_complete("192.0.2.11", facts, 15) == []


@pytest.mark.parametrize("level, command", [(None, "show privilege"), (1, "show privilege"), (14, "show privilege")])
def test_unknown_or_low_privilege_is_one_info_finding(level: int | None, command: str) -> None:
    """Unknown, or below 15: one INFO finding, also when the config itself is complete."""
    facts = ParseShowRunningConfig("hostname Switch\nend\n")
    findings = check_running_config_complete("192.0.2.11", facts, level)
    assert len(findings) == 1
    assert findings[0].severity == Severity.INFO
    assert findings[0].origin_command == command


def test_incomplete_config_at_level_15_is_one_info_finding() -> None:
    """Level 15 but no "end" line: the device didn't send the whole config."""
    facts = ParseShowRunningConfig("hostname Switch\n")
    findings = check_running_config_complete("192.0.2.11", facts, 15)
    assert [finding.origin_command for finding in findings] == ["show running-config"]


def test_runner_at_level_15_runs_the_config_rules() -> None:
    """The sample's access ports without BPDU guard are found."""
    facts = ParseShowRunningConfig((SAMPLES / "show_running_config_iol_l2.txt").read_text(encoding="utf-8"))
    rules = [finding.rule for finding in run_running_config_rules("192.0.2.11", facts, 15)]
    assert "bpdu-guard" in rules
    assert "running-config-complete" not in rules


def test_runner_below_15_returns_only_the_guard() -> None:
    """The same config at level 1: no config rule runs, only the guard's finding."""
    facts = ParseShowRunningConfig((SAMPLES / "show_running_config_iol_l2.txt").read_text(encoding="utf-8"))
    rules = [finding.rule for finding in run_running_config_rules("192.0.2.11", facts, 1)]
    assert rules == ["running-config-complete"]


def test_runner_at_level_15_runs_the_password_rule() -> None:
    """A weak password in a complete config is found through the runner."""
    facts = ParseShowRunningConfig("enable password 7 0822455D0A16\n" + HTTP_OFF + "end\n")
    rules = [finding.rule for finding in run_running_config_rules("192.0.2.11", facts, 15)]
    assert rules == ["weak-password-storage"]


@pytest.mark.parametrize(
    "config, where, severity",
    [
        # enable: plain text, type 7, and a level before the type
        ("enable password cisco\n", "enable", Severity.HIGH),
        ("enable password 7 0822455D0A16\n", "enable", Severity.HIGH),
        ("enable secret 4 tnhtc92DXBhelxjYk8LWJrPV36S2i4ntXrpb4RFmfqY\n", "enable", Severity.HIGH),
        ("enable secret 5 $1$abcd$abcdefghijklmnopqrstu.\n", "enable", Severity.LOW),
        ("enable secret level 15 5 $1$abcd$abcdefghijklmnopqrstu.\n", "enable", Severity.LOW),
        # username: the keyword after privilege, and a user without a password
        ("username admin privilege 15 password 0 cisco\n", "username admin", Severity.HIGH),
        ("username admin password 7 0822455D0A16\n", "username admin", Severity.HIGH),
        ("username admin privilege 15 secret 5 $1$abcd$abcdefghijklmnopqrstu.\n", "username admin", Severity.LOW),
        ("username guest nopassword\n", "username guest", Severity.HIGH),
        # line passwords, with and without a type
        ("line con 0\n password cisco\n login\n", "line con 0", Severity.HIGH),
        ("line vty 0 4\n password 7 0822455D0A16\n login\n", "line vty 0 4", Severity.HIGH),
    ],
)
def test_weak_password_is_one_finding(config: str, where: str, severity: Severity) -> None:
    """Each weakly stored password is one finding, at its place, with the severity of its type."""
    findings = check_weak_password_storage("192.0.2.11", ParseShowRunningConfig(config))
    assert [(finding.where, finding.severity) for finding in findings] == [(where, severity)]
    assert findings[0].rule == "weak-password-storage"


@pytest.mark.parametrize(
    "config",
    [
        "enable secret 9 $9$abcdefghijklmn$abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ\n",
        "enable secret 8 $8$abcdefghijklmn$abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ\n",
        "username admin privilege 15 secret 9 $9$abcdefghijklmn$abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ\n",
        "line vty 0 4\n login local\n transport input ssh\n",  # no password on the line
        "enable secret\n",  # nothing after the keyword: not a stored password
    ],
)
def test_strong_or_no_password_is_no_finding(config: str) -> None:
    """Types 8 and 9, a line without a password, and a cut-off line: nothing to report."""
    assert check_weak_password_storage("192.0.2.11", ParseShowRunningConfig(config)) == []


def test_lab_sample_passwords_are_no_finding() -> None:
    """The sample's only stored password is "username auditor ... secret 9"."""
    facts = ParseShowRunningConfig((SAMPLES / "show_running_config_iol_l2.txt").read_text(encoding="utf-8"))
    assert check_weak_password_storage("192.0.2.11", facts) == []


def test_each_weak_password_is_its_own_finding() -> None:
    """Three places in one config: three findings, in config order."""
    config = ParseShowRunningConfig(
        "enable password 7 0822455D0A16\n"
        "username admin password 0 cisco\n"
        "line vty 0 4\n password 7 0822455D0A16\n login\n"
    )
    findings = check_weak_password_storage("192.0.2.11", config)
    assert [finding.where for finding in findings] == ["enable", "username admin", "line vty 0 4"]


def test_weak_password_findings_never_contain_the_password() -> None:
    """The password and hash text appear in no field of any finding: a report must never hold a secret."""
    config = ParseShowRunningConfig(
        "enable password 7 LEAKTEST01\n"
        "enable secret 5 $1$LEAKTEST02\n"
        "username admin privilege 15 password 0 LEAKTEST03\n"
        "line con 0\n password LEAKTEST04\n login\n"
    )
    findings = check_weak_password_storage("192.0.2.11", config)
    assert len(findings) == 4
    for finding in findings:
        for text in (finding.problem, finding.fix, finding.where, finding.origin_command):
            assert "LEAKTEST" not in text


def test_username_fix_keeps_the_privilege_level() -> None:
    """Setting a new secret must not drop the user's privilege, so the fix repeats it."""
    config = ParseShowRunningConfig("username admin privilege 15 password 7 0822455D0A16\n")
    findings = check_weak_password_storage("192.0.2.11", config)
    assert " username admin privilege 15 algorithm-type scrypt secret <new password>\n" in findings[0].fix


def test_enable_password_fix_removes_it() -> None:
    """An enable password is replaced by a secret and then removed."""
    findings = check_weak_password_storage("192.0.2.11", ParseShowRunningConfig("enable password cisco\n"))
    assert " no enable password\n" in findings[0].fix


@pytest.mark.parametrize("protocols", ["telnet", "all", "telnet ssh", "ssh telnet"])
def test_vty_accepting_telnet_is_a_high_finding(protocols: str) -> None:
    """Telnet alone, all protocols, or Telnet next to SSH: Telnet is accepted."""
    section, lines = line_section(f"line vty 0 4\n login local\n transport input {protocols}\n")
    findings = check_vty_telnet("192.0.2.11", section, lines)
    assert [(finding.where, finding.severity) for finding in findings] == [("line vty 0 4", Severity.HIGH)]
    assert findings[0].rule == "vty-telnet"
    assert "line vty 0 4\n transport input ssh\n" in findings[0].fix


@pytest.mark.parametrize("protocols", ["ssh", "none"])
def test_vty_with_ssh_or_none_is_no_finding(protocols: str) -> None:
    """Only SSH, or no remote login at all: nothing to report."""
    section, lines = line_section(f"line vty 0 4\n login local\n transport input {protocols}\n")
    assert check_vty_telnet("192.0.2.11", section, lines) == []


def test_vty_without_transport_input_is_an_info_finding() -> None:
    """No transport input line: the default depends on the IOS version, so only INFO."""
    section, lines = line_section("line vty 0 4\n login local\n")
    findings = check_vty_telnet("192.0.2.11", section, lines)
    assert [(finding.where, finding.severity) for finding in findings] == [("line vty 0 4", Severity.INFO)]


def test_each_vty_section_is_checked_on_its_own() -> None:
    """0 4 accepts Telnet, 5 15 has no transport input line: two findings, each at its own section."""
    config = "line vty 0 4\n transport input telnet ssh\nline vty 5 15\n login local\n"
    findings = line_findings(config, "vty-telnet")
    assert [(finding.where, finding.severity) for finding in findings] == [
        ("line vty 0 4", Severity.HIGH),
        ("line vty 5 15", Severity.INFO),
    ]


def test_console_line_is_not_checked_for_telnet() -> None:
    """Only vty lines are remote logins: a console line is left out."""
    assert line_findings("line con 0\n transport input telnet\n", "vty-telnet") == []


def test_lab_sample_vty_is_no_finding() -> None:
    """The sample's line vty 0 4 has transport input ssh."""
    config = (SAMPLES / "show_running_config_iol_l2.txt").read_text(encoding="utf-8")
    assert line_findings(config, "vty-telnet") == []


def test_runner_at_level_15_runs_the_vty_telnet_rule() -> None:
    """Telnet on a vty in a complete config is found through the runner."""
    facts = ParseShowRunningConfig("line vty 0 4\n transport input telnet\nend\n")
    rules = [finding.rule for finding in run_running_config_rules("192.0.2.11", facts, 15)]
    assert "vty-telnet" in rules  # vty-access-class too: this vty has no ACL


def test_get_defined_acls_finds_numbered_and_named_ipv4_acls() -> None:
    """Numbered, standard and extended named ACLs are found; an IPv6 ACL doesn't filter IPv4, so it isn't."""
    config = (
        "access-list 10 permit 192.0.2.0 0.0.0.255\n"
        "ip access-list standard MGMT\n permit 192.0.2.0 0.0.0.255\n"
        "ip access-list extended EDGE\n permit ip any any\n"
        "ipv6 access-list V6\n permit ipv6 any any\n"
    )
    assert get_defined_acls(ParseShowRunningConfig(config)) == {"10", "MGMT", "EDGE"}


@pytest.mark.parametrize(
    "config",
    [
        "access-list 10 permit 192.0.2.0 0.0.0.255\nline vty 0 4\n access-class 10 in\n",  # numbered
        "ip access-list standard MGMT\n permit 192.0.2.0 0.0.0.255\nline vty 0 4\n access-class MGMT in\n",
        "ip access-list extended MGMT\n permit tcp 192.0.2.0 0.0.0.255 any eq 22\nline vty 0 4\n access-class MGMT in\n",
        "ip access-list standard MGMT\n permit 192.0.2.0 0.0.0.255\nline vty 0 4\n access-class MGMT in vrf-also\n",
        "line vty 0 4\n transport input none\n",  # nobody can log in: nothing to restrict
    ],
)
def test_vty_with_a_defined_access_class_is_no_finding(config: str) -> None:
    """An inbound access-class naming an ACL that exists, or no remote login at all: nothing to report."""
    section, lines = line_section(config)
    defined_acls = get_defined_acls(ParseShowRunningConfig(config))
    assert check_vty_access_class("192.0.2.11", section, lines, defined_acls) == []


@pytest.mark.parametrize(
    "config",
    [
        "line vty 0 4\n login local\n",  # no access-class at all
        "access-list 10 permit 192.0.2.0 0.0.0.255\nline vty 0 4\n access-class 10 out\n",  # outgoing only
        "ipv6 access-list MGMT6\n permit ipv6 any any\nline vty 0 4\n ipv6 access-class MGMT6 in\n",  # IPv6 only
    ],
)
def test_vty_without_an_inbound_access_class_is_a_medium_finding(config: str) -> None:
    """No inbound IPv4 access-class: any address can try to log in."""
    section, lines = line_section(config)
    defined_acls = get_defined_acls(ParseShowRunningConfig(config))
    findings = check_vty_access_class("192.0.2.11", section, lines, defined_acls)
    assert [(finding.where, finding.severity) for finding in findings] == [("line vty 0 4", Severity.MEDIUM)]
    assert findings[0].rule == "vty-access-class"
    assert "has no access-class" in findings[0].problem
    assert "line vty 0 4\n access-class MGMT-ACCESS in\n" in findings[0].fix


def test_vty_with_an_undefined_access_class_is_a_medium_finding() -> None:
    """access-class 99 in, but no ACL 99 (only ACL 10): the line only looks protected."""
    config = "access-list 10 permit 192.0.2.0 0.0.0.255\nline vty 0 4\n access-class 99 in\n"
    section, lines = line_section(config)
    defined_acls = get_defined_acls(ParseShowRunningConfig(config))
    findings = check_vty_access_class("192.0.2.11", section, lines, defined_acls)
    assert [finding.severity for finding in findings] == [Severity.MEDIUM]
    assert "ACL 99 isn't defined" in findings[0].problem


def test_access_list_number_must_match_exactly() -> None:
    """ACL 100 is defined, the vty uses 10: "access-list 100 ..." must not count as ACL 10."""
    config = "access-list 100 permit tcp any any eq 22\nline vty 0 4\n access-class 10 in\n"
    section, lines = line_section(config)
    defined_acls = get_defined_acls(ParseShowRunningConfig(config))
    findings = check_vty_access_class("192.0.2.11", section, lines, defined_acls)
    assert "ACL 10 isn't defined" in findings[0].problem


def test_each_vty_section_gets_its_own_access_class_finding() -> None:
    """0 4 is restricted, 5 15 isn't: one finding, at 5 15."""
    config = (
        "access-list 10 permit 192.0.2.0 0.0.0.255\n"
        "line vty 0 4\n access-class 10 in\n"
        "line vty 5 15\n login local\n"
    )
    findings = line_findings(config, "vty-access-class")
    assert [finding.where for finding in findings] == ["line vty 5 15"]


def test_console_line_is_not_checked_for_access_class() -> None:
    """Only vty lines are remote logins: a console line is left out."""
    assert line_findings("line con 0\n login local\n", "vty-access-class") == []


def test_lab_sample_vty_has_no_access_class() -> None:
    """The sample's line vty 0 4 has no access-class: one finding, as on SW1."""
    config = (SAMPLES / "show_running_config_iol_l2.txt").read_text(encoding="utf-8")
    findings = line_findings(config, "vty-access-class")
    assert [finding.where for finding in findings] == ["line vty 0 4"]


def test_runner_at_level_15_runs_the_vty_access_class_rule() -> None:
    """A vty with SSH but no ACL in a complete config is found through the runner."""
    facts = ParseShowRunningConfig("line vty 0 4\n transport input ssh\n exec-timeout 5 0\n" + HTTP_OFF + "end\n")
    rules = [finding.rule for finding in run_running_config_rules("192.0.2.11", facts, 15)]
    assert rules == ["vty-access-class"]


@pytest.mark.parametrize(
    "config, severity",
    [
        ("ip http server\nno ip http secure-server\n", Severity.HIGH),  # plain HTTP
        ("no ip http server\nip http secure-server\n", Severity.MEDIUM),  # HTTPS
    ],
)
def test_web_server_on_is_one_finding(config: str, severity: Severity) -> None:
    """A server turned on is one finding; the other, turned off explicitly, gives none."""
    findings = check_http_server("192.0.2.11", ParseShowRunningConfig(config))
    assert [finding.severity for finding in findings] == [severity]
    assert findings[0].rule == "http-server"


def test_both_web_servers_off_is_no_finding() -> None:
    """Both "no" lines printed: the config says both are off."""
    assert check_http_server("192.0.2.11", ParseShowRunningConfig(HTTP_OFF)) == []


def test_web_server_not_in_config_is_one_info_finding_each() -> None:
    """Neither line for either server: the default decides, so one INFO finding per server."""
    findings = check_http_server("192.0.2.11", ParseShowRunningConfig("hostname Switch\n"))
    assert [finding.severity for finding in findings] == [Severity.INFO, Severity.INFO]
    assert "'ip http server'" in findings[0].problem
    assert "'ip http secure-server'" in findings[1].problem


def test_lab_sample_runs_both_web_servers() -> None:
    """The sample has ip http server and ip http secure-server, as on SW1: one HIGH and one MEDIUM."""
    facts = ParseShowRunningConfig((SAMPLES / "show_running_config_iol_l2.txt").read_text(encoding="utf-8"))
    findings = check_http_server("192.0.2.11", facts)
    assert [finding.severity for finding in findings] == [Severity.HIGH, Severity.MEDIUM]


def test_runner_at_level_15_runs_the_http_server_rule() -> None:
    """Plain HTTP in a complete config is found through the runner."""
    facts = ParseShowRunningConfig("ip http server\nno ip http secure-server\nend\n")
    rules = [finding.rule for finding in run_running_config_rules("192.0.2.11", facts, 15)]
    assert rules == ["http-server"]


ACL_10 = "access-list 10 permit 192.0.2.0 0.0.0.255\n"  # a defined ACL for the community lines below


@pytest.mark.parametrize(
    "config, severity",
    [
        (ACL_10 + "snmp-server community Xy7community-rw RW 10\n", Severity.HIGH),  # write access
        (ACL_10 + "snmp-server community public RO 10\n", Severity.HIGH),  # guessable
        (ACL_10 + "snmp-server community PassWord RO 10\n", Severity.HIGH),  # guessable in any case
        ("snmp-server community Xy7community-ro RO\n", Severity.MEDIUM),  # no ACL
        ("snmp-server community Xy7community-ro RO 20\n", Severity.MEDIUM),  # ACL 20 not defined
        (ACL_10 + "snmp-server community Xy7community-ro RO 10\n", Severity.LOW),  # defined ACL: still clear text
        (ACL_10 + "snmp-server community Xy7community-ro 10\n", Severity.LOW),  # no access word = RO
        (ACL_10 + "snmp-server community Xy7community-ro view V1 RO 10\n", Severity.LOW),  # view name skipped
        (ACL_10 + "snmp-server community Xy7community-ro RO ipv6 V6ACL 10\n", Severity.LOW),  # ipv6 name skipped
        ("snmp-server community Xy7community-ro RO ipv6 V6ACL\n", Severity.MEDIUM),  # IPv6 ACL only
    ],
)
def test_snmp_community_is_one_finding(config: str, severity: Severity) -> None:
    """One community line is one finding, with the worst severity of its problems."""
    findings = check_snmp_community("192.0.2.11", ParseShowRunningConfig(config))
    assert [finding.severity for finding in findings] == [severity]
    assert findings[0].rule == "snmp-community"
    assert findings[0].where == "snmp-server community #1"


def test_no_snmp_community_is_no_finding() -> None:
    """No community lines: SNMPv1/v2c is off. The lab sample has none either."""
    assert check_snmp_community("192.0.2.11", ParseShowRunningConfig("snmp-server location Lab\n")) == []
    facts = ParseShowRunningConfig((SAMPLES / "show_running_config_iol_l2.txt").read_text(encoding="utf-8"))
    assert check_snmp_community("192.0.2.11", facts) == []


def test_each_snmp_community_is_its_own_finding() -> None:
    """Two community lines: two findings, named by their number."""
    config = "snmp-server community Xy7community-ro RO\nsnmp-server community Xy7community-rw RW\n"
    findings = check_snmp_community("192.0.2.11", ParseShowRunningConfig(config))
    assert [finding.where for finding in findings] == ["snmp-server community #1", "snmp-server community #2"]
    assert [finding.severity for finding in findings] == [Severity.MEDIUM, Severity.HIGH]


def test_snmp_findings_never_contain_the_community() -> None:
    """The string is a secret: it is in no part of any finding, guessable or not."""
    config = (
        ACL_10
        + "snmp-server community Xy7community-ro RO 10\n"
        + "snmp-server community Xy7community-rw RW\n"
        + "snmp-server community public RO\n"
    )
    findings = check_snmp_community("192.0.2.11", ParseShowRunningConfig(config))
    assert len(findings) == 3
    for finding in findings:
        for text in (finding.problem, finding.fix, finding.where):
            assert "Xy7community" not in text
            assert "public" not in text


def test_runner_at_level_15_runs_the_snmp_community_rule() -> None:
    """A community in a complete config is found through the runner."""
    facts = ParseShowRunningConfig("snmp-server community Xy7community-ro RO\n" + HTTP_OFF + "end\n")
    rules = [finding.rule for finding in run_running_config_rules("192.0.2.11", facts, 15)]
    assert rules == ["snmp-community"]


def cdp_output(interface: str, capabilities: str) -> ParseShowCdpNeighborsDetail:
    """Parsed show cdp neighbors detail with one neighbor on our interface: only the lines the rule reads."""
    return ParseShowCdpNeighborsDetail(
        "-------------------------\n"
        "Device ID: Neighbor.example.com\n"
        f"Platform: cisco Device,  Capabilities: {capabilities} \n"
        f"Interface: {interface},  Port ID (outgoing port): GigabitEthernet0/1\n"
    )


ACCESS_PORT_ET02 = "interface Ethernet0/2\n switchport mode access\n"


def test_access_port_without_cdp_data_is_a_medium_finding() -> None:
    """No CDP output in the scan: what is connected is unknown, so the port is reported, and the text says so."""
    findings = check_cdp_on_access_ports("192.0.2.11", ParseShowRunningConfig(ACCESS_PORT_ET02), None)
    assert [(finding.severity, finding.where) for finding in findings] == [(Severity.MEDIUM, "Ethernet0/2")]
    assert findings[0].rule == "cdp-on-access-ports"
    assert "unknown" in findings[0].problem


@pytest.mark.parametrize(
    "cdp_facts",
    [
        ParseShowCdpNeighborsDetail(""),  # CDP output without neighbors
        cdp_output("Ethernet0/3", "Router Switch"),  # a switch, but on another port
        cdp_output("Ethernet0/2", "Host"),  # a PC on this port
    ],
)
def test_access_port_without_a_network_neighbor_is_a_medium_finding(cdp_facts: ParseShowCdpNeighborsDetail) -> None:
    """CDP output that shows no router, switch or phone on the port: CDP isn't needed there."""
    findings = check_cdp_on_access_ports("192.0.2.11", ParseShowRunningConfig(ACCESS_PORT_ET02), cdp_facts)
    assert [(finding.severity, finding.where) for finding in findings] == [(Severity.MEDIUM, "Ethernet0/2")]
    assert "unknown" not in findings[0].problem


@pytest.mark.parametrize("capabilities", ["Router", "Switch IGMP", "Host Phone Two-port Mac Relay"])
def test_access_port_with_a_router_switch_or_phone_is_no_finding(capabilities: str) -> None:
    """CDP is used on the port: a network device, or a phone learning its voice VLAN."""
    cdp_facts = cdp_output("Ethernet0/2", capabilities)
    assert check_cdp_on_access_ports("192.0.2.11", ParseShowRunningConfig(ACCESS_PORT_ET02), cdp_facts) == []


@pytest.mark.parametrize(
    "config",
    [
        ACCESS_PORT_ET02 + " no cdp enable\n",  # off on the port
        "no cdp run\n" + ACCESS_PORT_ET02,  # off on the whole device
        "interface Ethernet0/2\n switchport mode trunk\n",  # a trunk
        "interface Ethernet0/2\n description no mode line\n",  # no mode line (DTP)
    ],
)
def test_ports_with_cdp_off_or_not_access_are_no_finding(config: str) -> None:
    """CDP turned off, or not an access port: nothing to report."""
    assert check_cdp_on_access_ports("192.0.2.11", ParseShowRunningConfig(config), None) == []


def test_lab_sample_access_ports_have_network_neighbors() -> None:
    """In the lab, Et0/0 has a switch and Et0/2 a router on the other end: CDP is used on both."""
    facts = ParseShowRunningConfig((SAMPLES / "show_running_config_iol_l2.txt").read_text(encoding="utf-8"))
    cdp_text = (SAMPLES / "show_cdp_neighbors_detail_iol_l2.txt").read_text(encoding="utf-8")
    assert check_cdp_on_access_ports("192.0.2.11", facts, ParseShowCdpNeighborsDetail(cdp_text)) == []


@pytest.mark.parametrize("timeout", ["exec-timeout 3 0", "exec-timeout 5 0", "exec-timeout 4 59"])
def test_exec_timeout_of_5_minutes_or_less_is_no_finding(timeout: str) -> None:
    """At most MAX_EXEC_TIMEOUT_SECONDS: idle sessions close soon enough."""
    section, lines = line_section(f"line vty 0 4\n login local\n {timeout}\n")
    assert check_exec_timeout("192.0.2.11", section, lines) == []


@pytest.mark.parametrize(
    "timeout_line",
    [
        "",  # no exec-timeout line: IOS's default of 10 minutes
        " exec-timeout 5 1\n",  # one second over
        " exec-timeout 10 0\n",  # the default, written out
        " exec-timeout 60\n",  # seconds left out
        " exec-timeout 0 0\n",  # never
        " no exec-timeout\n",  # never
    ],
)
def test_long_missing_or_no_exec_timeout_is_a_low_finding(timeout_line: str) -> None:
    """Longer than 5 minutes, IOS's 10-minute default, or never: one LOW finding for the section."""
    section, lines = line_section("line vty 0 4\n login local\n" + timeout_line)
    findings = check_exec_timeout("192.0.2.11", section, lines)
    assert [(finding.where, finding.severity) for finding in findings] == [("line vty 0 4", Severity.LOW)]
    assert findings[0].rule == "exec-timeout"
    assert "line vty 0 4\n exec-timeout 5 0\n" in findings[0].fix


@pytest.mark.parametrize(
    "config",
    [
        "line aux 0\n no exec\n",  # no EXEC session on the line
        "line vty 0 4\n transport input none\n",  # no remote login
    ],
)
def test_lines_without_a_session_are_no_exec_timeout_finding(config: str) -> None:
    """Nobody gets a session on these lines, so there is nothing to time out."""
    section, lines = line_section(config)
    assert check_exec_timeout("192.0.2.11", section, lines) == []


def test_console_with_transport_input_none_is_still_checked() -> None:
    """On the console, transport input only controls reverse telnet: a local session still opens."""
    section, lines = line_section("line con 0\n transport input none\n")
    assert [finding.where for finding in check_exec_timeout("192.0.2.11", section, lines)] == ["line con 0"]


def test_each_line_section_gets_its_own_exec_timeout_finding() -> None:
    """con, aux and vty are each checked on their own; a non-line section is not checked."""
    config = (
        "interface Ethernet0/1\n description not a line\n"
        "line con 0\n exec-timeout 0 0\n"
        "line aux 0\n"
        "line vty 0 4\n exec-timeout 5 0\n"
        "line vty 5 15\n exec-timeout 15 0\n"
    )
    findings = line_findings(config, "exec-timeout")
    assert [finding.where for finding in findings] == ["line con 0", "line aux 0", "line vty 5 15"]


def test_lab_sample_lines_have_no_exec_timeout() -> None:
    """The sample's con 0, aux 0 and vty 0 4 have no exec-timeout line, as on SW1: three LOW findings."""
    config = (SAMPLES / "show_running_config_iol_l2.txt").read_text(encoding="utf-8")
    findings = line_findings(config, "exec-timeout")
    assert [finding.where for finding in findings] == ["line con 0", "line aux 0", "line vty 0 4"]


def test_runner_at_level_15_runs_the_exec_timeout_rule() -> None:
    """A console without exec-timeout in a complete config is found through the runner."""
    facts = ParseShowRunningConfig("line con 0\n logging synchronous\n" + HTTP_OFF + "end\n")
    rules = [finding.rule for finding in run_running_config_rules("192.0.2.11", facts, 15)]
    assert rules == ["exec-timeout"]


def test_check_lines_runs_each_check_on_its_kind_of_line() -> None:
    """con and aux get exec-timeout only, vty gets all three, section by section; other lines nothing."""
    config = (
        "line con 0\n transport input telnet\n"  # telnet on the console: no vty-telnet finding
        "line aux 0\n"
        "line vty 0 4\n transport input telnet\n"
        "line tty 1\n"  # not con, aux or vty: not checked
    )
    findings = check_lines("192.0.2.11", ParseShowRunningConfig(config))
    assert [(finding.where, finding.rule) for finding in findings] == [
        ("line con 0", "exec-timeout"),
        ("line aux 0", "exec-timeout"),
        ("line vty 0 4", "vty-telnet"),
        ("line vty 0 4", "vty-access-class"),
        ("line vty 0 4", "exec-timeout"),
    ]
