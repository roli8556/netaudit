"""Tests for netaudit/rules/run_rules.py: run_rules parses the outputs and runs the rules that have their facts."""

from datetime import datetime
from pathlib import Path

from netaudit.advisories import Advisory, read_advisory
from netaudit.rules.run_rules import run_rules

SAMPLES = Path(__file__).parent / "samples"
# A fixed "now" for every rule that compares dates, so the tests give the same answer on any day.
NOW = datetime(2026, 5, 1, 12, 0)


def test_run_rules_parses_show_version_and_runs_its_rules() -> None:
    """With show version in the outputs, its rules run and their findings come back."""
    findings = run_rules("192.0.2.11", {"show version": "Configuration register is 0x2142"}, None, NOW)
    assert [finding.rule for finding in findings] == ["config-register"]
    assert findings[0].host_ip == "192.0.2.11"


def test_run_rules_without_show_version_finds_nothing() -> None:
    """A rule only runs when the command it needs was collected."""
    assert run_rules("192.0.2.11", {}, None, NOW) == []


def test_run_rules_on_the_lab_switch_finds_nothing() -> None:
    """The IOL sample has no problems the rules know about yet, also not in the real IOS XE advisory."""
    output = (SAMPLES / "show_version_iol_l2.txt").read_text(encoding="utf-8")
    advisory = read_advisory(SAMPLES / "csaf" / "cisco-sa-iosxe-tls-dos-tvgldezl.json")
    assert run_rules("192.0.2.11", {"show version": output}, [advisory], NOW) == []


def test_run_rules_runs_the_uptime_rule_too() -> None:
    """A long-running device gets an uptime finding from run_rules."""
    findings = run_rules("192.0.2.11", {"show version": "SW uptime is 3 years, 1 week\n"}, None, NOW)
    assert [finding.rule for finding in findings] == ["uptime"]


def test_run_rules_runs_the_software_age_rule_with_its_now() -> None:
    """run_rules passes its now on: the same output is old at one time and not at another."""
    output = "Compiled Mon 01-Mar-21 10:00 by prod_rel_team\n"
    assert [finding.rule for finding in run_rules("192.0.2.11", {"show version": output}, None, NOW)] == [
        "software-age"
    ]
    assert run_rules("192.0.2.11", {"show version": output}, None, datetime(2021, 6, 1)) == []


def test_run_rules_runs_the_password_recovery_rule() -> None:
    """run_rules includes the new rule for show version."""
    output = "The password-recovery mechanism is enabled.\n"
    findings = run_rules("192.0.2.11", {"show version": output}, None, NOW)
    assert [finding.rule for finding in findings] == ["password-recovery"]


def test_run_rules_runs_the_reload_reason_rule() -> None:
    """run_rules includes the reload reason rule for show version."""
    output = "Last reload reason: Critical software exception\n"
    findings = run_rules("192.0.2.11", {"show version": output}, None, NOW)
    assert [finding.rule for finding in findings] == ["reload-reason"]


def test_run_rules_checks_known_vulnerabilities_with_advisory_data() -> None:
    """With a list of advisories, run_rules runs the vulnerability rule too."""
    advisory = Advisory(
        id="cisco-sa-test-ABCD1234",
        title="Test Vulnerability",
        url="https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-test-ABCD1234",
        cves=["CVE-2026-20004"],
        cvss=7.4,
        severity="HIGH",
        affected={"IOS": ["15.2(7)E3"]},
        conditions=None,
    )
    output = "Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M), Version 15.2(7)E3, RELEASE"
    findings = run_rules("192.0.2.11", {"show version": output}, [advisory], NOW)
    assert [finding.rule for finding in findings] == ["known-vulnerability"]


def test_run_rules_without_advisory_data_skips_the_vulnerability_rule() -> None:
    """None means no advisory data was downloaded: the rule doesn't run (and doesn't crash)."""
    output = "Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M), Version 15.2(7)E3, RELEASE"
    assert run_rules("192.0.2.11", {"show version": output}, None, NOW) == []


def test_run_rules_runs_the_bpdu_guard_rule_on_the_running_config() -> None:
    """An access port without BPDU guard in the running-config is found, also without show version
    (a failed show version must not stop the running-config rules)."""
    outputs = {
        "show privilege": "Current privilege level is 15\n",
        "show running-config": (
            "interface Ethernet0/2\n switchport mode access\n no cdp enable\n"  # no cdp: only BPDU guard
            "no ip http server\nno ip http secure-server\n"  # so http-server finds nothing
            "end\n"
        ),
    }
    findings = run_rules("192.0.2.11", outputs, None, NOW)
    assert [finding.rule for finding in findings] == ["bpdu-guard"]


def test_run_rules_without_show_privilege_runs_only_the_guard() -> None:
    """A scan without show privilege (failed, or from before it was collected): only the guard's finding."""
    outputs = {"show running-config": "interface Ethernet0/2\n switchport mode access\nend\n"}
    findings = run_rules("192.0.2.11", outputs, None, NOW)
    assert [finding.rule for finding in findings] == ["running-config-complete"]


def test_run_rules_below_level_15_runs_only_the_guard() -> None:
    """Level 1: the config can't be trusted, so BPDU guard isn't checked."""
    outputs = {
        "show privilege": "Current privilege level is 1\n",
        "show running-config": "interface Ethernet0/2\n switchport mode access\nend\n",
    }
    findings = run_rules("192.0.2.11", outputs, None, NOW)
    assert [finding.rule for finding in findings] == ["running-config-complete"]


def test_run_rules_with_only_show_privilege_finds_nothing() -> None:
    """No running-config: no config rules and no guard finding (nothing to judge)."""
    assert run_rules("192.0.2.11", {"show privilege": "Current privilege level is 1\n"}, None, NOW) == []


def test_run_rules_runs_every_running_config_rule() -> None:
    """One problem per running-config rule in one complete config at level 15: each rule's finding comes
    back through run_rules, so a rule written but not wired in would be missing here."""
    outputs = {
        "show privilege": "Current privilege level is 15\n",
        "show running-config": (
            "enable password 7 0822455D0A16\n"
            "interface Ethernet0/2\n switchport mode access\n"
            "line vty 0 4\n transport input telnet\n"  # Telnet, and no access-class
            "ip http server\nno ip http secure-server\n"  # plain HTTP on, HTTPS off
            "snmp-server community Xy7community-ro RO\n"  # SNMPv2c without an ACL
            "end\n"
        ),
    }
    findings = run_rules("192.0.2.11", outputs, None, NOW)
    assert sorted(finding.rule for finding in findings) == [
        "bpdu-guard",
        "cdp-on-access-ports",
        "exec-timeout",
        "http-server",
        "snmp-community",
        "vty-access-class",
        "vty-telnet",
        "weak-password-storage",
    ]


def test_run_rules_runs_the_dtp_rule_on_show_interfaces_switchport() -> None:
    """A dynamic auto port in show interfaces switchport is found through run_rules."""
    outputs = {"show interfaces switchport": "Name: Et0/1\nAdministrative Mode: dynamic auto\n"}
    assert [finding.rule for finding in run_rules("192.0.2.11", outputs, None, NOW)] == ["dtp"]


def test_run_rules_runs_the_native_vlan_rule_on_show_interfaces_switchport() -> None:
    """A trunk with native VLAN 1 is found through run_rules (no DTP: it doesn't negotiate)."""
    outputs = {
        "show interfaces switchport": (
            "Name: Et0/1\nAdministrative Mode: trunk\nNegotiation of Trunking: Off\n"
            "Trunking Native Mode VLAN: 1 (default)\n"
        )
    }
    assert [finding.rule for finding in run_rules("192.0.2.11", outputs, None, NOW)] == ["native-vlan-1"]


def test_run_rules_runs_the_access_vlan_rule_on_show_interfaces_switchport() -> None:
    """A static access port in VLAN 1 is found through run_rules (no DTP: it doesn't negotiate)."""
    outputs = {
        "show interfaces switchport": (
            "Name: Et0/1\nAdministrative Mode: static access\nNegotiation of Trunking: Off\n"
            "Access Mode VLAN: 1 (default)\n"
        )
    }
    assert [finding.rule for finding in run_rules("192.0.2.11", outputs, None, NOW)] == ["access-vlan-1"]


def test_run_rules_with_only_show_cdp_neighbors_detail_finds_nothing_yet() -> None:
    """Its facts are parsed on their own, but no rule uses them yet."""
    assert run_rules("192.0.2.11", {"show cdp neighbors detail": ""}, None, NOW) == []


def test_run_rules_runs_the_unused_port_rule_on_show_interfaces() -> None:
    """A port with nothing connected in show interfaces is found through run_rules."""
    outputs = {"show interfaces": "GigabitEthernet1/0/2 is down, line protocol is down (notconnect) \n"}
    assert [finding.rule for finding in run_rules("192.0.2.11", outputs, None, NOW)] == ["unused-port-not-shutdown"]


def test_run_rules_with_only_show_vlan_finds_nothing_yet() -> None:
    """Its facts are parsed on their own, but no rule uses them yet."""
    assert run_rules("192.0.2.11", {"show vlan": ""}, None, NOW) == []


def test_run_rules_with_only_show_spanning_tree_finds_nothing_yet() -> None:
    """Its facts are parsed on their own, but no rule uses them yet."""
    assert run_rules("192.0.2.11", {"show spanning-tree": ""}, None, NOW) == []


def test_run_rules_with_only_show_vtp_status_finds_nothing_yet() -> None:
    """Its facts are parsed on their own, but no rule uses them yet."""
    assert run_rules("192.0.2.11", {"show vtp status": ""}, None, NOW) == []


CDP_ROUTER_ON_ET02 = (
    "-------------------------\n"
    "Device ID: Router.example.com\n"
    "Platform: cisco Router,  Capabilities: Router \n"
    "Interface: Ethernet0/2,  Port ID (outgoing port): GigabitEthernet0/1\n"
)
ACCESS_PORT_CONFIG = (
    "interface Ethernet0/2\n switchport mode access\n spanning-tree bpduguard enable\n"
    "no ip http server\nno ip http secure-server\n"  # so only the CDP rule can find something
    "end\n"
)


def test_run_rules_passes_the_cdp_neighbors_to_the_cdp_rule() -> None:
    """The same scan's CDP output reaches the rule: a router on the access port means no finding, and without
    the CDP output the port is reported."""
    outputs = {"show privilege": "Current privilege level is 15\n", "show running-config": ACCESS_PORT_CONFIG}
    findings = run_rules("192.0.2.11", outputs, None, NOW)
    assert [finding.rule for finding in findings] == ["cdp-on-access-ports"]
    outputs["show cdp neighbors detail"] = CDP_ROUTER_ON_ET02
    assert run_rules("192.0.2.11", outputs, None, NOW) == []


def test_run_rules_below_level_15_does_not_run_the_cdp_rule() -> None:
    """The CDP rule is behind the guard too: level 1 gives only the guard's finding."""
    outputs = {"show privilege": "Current privilege level is 1\n", "show running-config": ACCESS_PORT_CONFIG}
    findings = run_rules("192.0.2.11", outputs, None, NOW)
    assert [finding.rule for finding in findings] == ["running-config-complete"]
