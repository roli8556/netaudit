"""Tests for netaudit/rules/rules_interfaces_switchport.py. Facts are built from short pieces of show interfaces
switchport, as on a real device, plus the lab sample."""

from pathlib import Path

import pytest

from netaudit.findings import Severity
from netaudit.parsers import ParseShowInterfacesSwitchport
from netaudit.rules.rules_interfaces_switchport import check_access_vlan, check_dtp, check_native_vlan

SAMPLES = Path(__file__).parent / "samples"


def switchport(
    administrative_mode: str,
    operational_mode: str,
    negotiation: str,
    native_vlan: str = "1 (default)",
    native_tagging: str = "disabled",
    access_vlan: str = "1 (default)",
) -> ParseShowInterfacesSwitchport:
    """Parsed output for one port, Et0/1, with only the lines the rules read."""
    return ParseShowInterfacesSwitchport(
        "Name: Et0/1\n"
        "Switchport: Enabled\n"
        f"Administrative Mode: {administrative_mode}\n"
        f"Operational Mode: {operational_mode}\n"
        f"Negotiation of Trunking: {negotiation}\n"
        f"Trunking Native Mode VLAN: {native_vlan}\n"
        f"Administrative Native VLAN tagging: {native_tagging}\n"
        f"Access Mode VLAN: {access_vlan}\n"
    )


@pytest.mark.parametrize("mode", ["dynamic auto", "dynamic desirable"])
def test_dynamic_port_working_as_access_is_a_medium_finding(mode: str) -> None:
    """A dynamic port that didn't become a trunk: the fix makes it an access port."""
    findings = check_dtp("192.0.2.11", switchport(mode, "static access", "On"))
    assert [(finding.where, finding.severity) for finding in findings] == [("Et0/1", Severity.MEDIUM)]
    assert findings[0].rule == "dtp"
    assert "interface Et0/1\n switchport mode access\n" in findings[0].fix


def test_dynamic_port_working_as_trunk_is_made_a_static_trunk() -> None:
    """A dynamic port that negotiated a trunk: the fix keeps it a trunk, without DTP."""
    findings = check_dtp("192.0.2.11", switchport("dynamic desirable", "trunk", "On"))
    assert [finding.severity for finding in findings] == [Severity.MEDIUM]
    assert "interface Et0/1\n switchport mode trunk\n switchport nonegotiate\n" in findings[0].fix
    assert "switchport mode access" not in findings[0].fix


def test_trunk_that_still_negotiates_is_a_low_finding() -> None:
    """A static trunk with DTP still on: it only needs nonegotiate."""
    findings = check_dtp("192.0.2.11", switchport("trunk", "trunk", "On"))
    assert [(finding.where, finding.severity) for finding in findings] == [("Et0/1", Severity.LOW)]
    assert "interface Et0/1\n switchport nonegotiate\n" in findings[0].fix


@pytest.mark.parametrize(
    "facts",
    [
        switchport("static access", "static access", "Off"),  # an access port
        switchport("trunk", "trunk", "Off"),  # a trunk with nonegotiate
        switchport("private-vlan host", "private-vlan host", "Off"),  # a private VLAN host port
        ParseShowInterfacesSwitchport("Name: Et0/1\nSwitchport: Disabled\n"),  # a routed port
        ParseShowInterfacesSwitchport("Name: Et0/1\nSwitchport: Enabled\n"),  # no Administrative Mode line
        ParseShowInterfacesSwitchport(""),  # no switch ports at all (a router)
    ],
)
def test_ports_without_dtp_are_no_finding(facts: ParseShowInterfacesSwitchport) -> None:
    """No negotiation, or no switch port: nothing to report."""
    assert check_dtp("192.0.2.11", facts) == []


def test_lab_sample_dynamic_auto_ports() -> None:
    """On SW1, Et0/1 and Et0/3 are dynamic auto and work as access ports: one MEDIUM finding each."""
    output = (SAMPLES / "show_interfaces_switchport_iol_l2.txt").read_text(encoding="utf-8")
    findings = check_dtp("192.0.2.11", ParseShowInterfacesSwitchport(output))
    assert [(finding.where, finding.severity) for finding in findings] == [
        ("Et0/1", Severity.MEDIUM),
        ("Et0/3", Severity.MEDIUM),
    ]


@pytest.mark.parametrize("operational_mode", ["trunk", "down"])
def test_trunk_with_native_vlan_1_is_a_medium_finding(operational_mode: str) -> None:
    """A port configured as a trunk with the default native VLAN, working or down."""
    findings = check_native_vlan("192.0.2.11", switchport("trunk", operational_mode, "Off"))
    assert [(finding.where, finding.severity) for finding in findings] == [("Et0/1", Severity.MEDIUM)]
    assert findings[0].rule == "native-vlan-1"
    assert "interface Et0/1\n switchport trunk native vlan <unused VLAN>\n" in findings[0].fix


@pytest.mark.parametrize(
    "facts",
    [
        switchport("trunk", "trunk", "Off", native_vlan="999 (NATIVE-UNUSED)"),  # another native VLAN
        switchport("trunk", "trunk", "Off", native_tagging="enabled"),  # the native VLAN is tagged
        switchport("dynamic auto", "trunk", "On"),  # negotiated a trunk, not configured as one (B1's finding)
        switchport("static access", "static access", "Off"),  # an access port prints native VLAN 1 too
        ParseShowInterfacesSwitchport("Name: Et0/1\nSwitchport: Disabled\n"),  # a routed port
        ParseShowInterfacesSwitchport("Name: Et0/1\nAdministrative Mode: trunk\n"),  # no native VLAN line
    ],
)
def test_ports_without_an_untagged_native_vlan_1_trunk_are_no_finding(facts: ParseShowInterfacesSwitchport) -> None:
    """Not a configured trunk, another native VLAN, or a tagged one: nothing to report."""
    assert check_native_vlan("192.0.2.11", facts) == []


def test_lab_sample_has_no_trunk_so_no_native_vlan_finding() -> None:
    """SW1's ports are all access or dynamic auto now (no configured trunk): no finding."""
    output = (SAMPLES / "show_interfaces_switchport_iol_l2.txt").read_text(encoding="utf-8")
    assert check_native_vlan("192.0.2.11", ParseShowInterfacesSwitchport(output)) == []


@pytest.mark.parametrize(
    "facts",
    [
        switchport("static access", "static access", "Off"),  # configured access port
        switchport("static access", "down", "Off"),  # configured access port, link down
        switchport("dynamic auto", "static access", "On"),  # dynamic, working as access
        switchport("dynamic desirable", "down", "On"),  # dynamic, down: lands in VLAN 1 when it comes up
    ],
)
def test_port_in_vlan_1_is_a_medium_finding(facts: ParseShowInterfacesSwitchport) -> None:
    """Every port whose traffic goes into its access VLAN, when that is VLAN 1."""
    findings = check_access_vlan("192.0.2.11", facts)
    assert [(finding.where, finding.severity) for finding in findings] == [("Et0/1", Severity.MEDIUM)]
    assert findings[0].rule == "access-vlan-1"
    assert "interface Et0/1\n switchport access vlan <VLAN>\n" in findings[0].fix


@pytest.mark.parametrize(
    "facts",
    [
        switchport("static access", "static access", "Off", access_vlan="99 (MGMT)"),  # another VLAN
        switchport("trunk", "trunk", "Off"),  # a trunk prints access VLAN 1 but doesn't use it
        switchport("dynamic auto", "trunk", "On"),  # dynamic and trunking now
        switchport("private-vlan host", "private-vlan host", "Off"),  # a private VLAN host port
        ParseShowInterfacesSwitchport("Name: Et0/1\nSwitchport: Disabled\n"),  # a routed port
        ParseShowInterfacesSwitchport("Name: Et0/1\nAdministrative Mode: static access\n"),  # no VLAN line
    ],
)
def test_ports_not_using_vlan_1_are_no_finding(facts: ParseShowInterfacesSwitchport) -> None:
    """Another VLAN, or a port that doesn't use its access VLAN: nothing to report."""
    assert check_access_vlan("192.0.2.11", facts) == []


def test_lab_sample_dynamic_ports_are_in_vlan_1() -> None:
    """On SW1, Et0/0 and Et0/2 are in VLAN 99; Et0/1 and Et0/3 are dynamic auto, working as access in VLAN 1."""
    output = (SAMPLES / "show_interfaces_switchport_iol_l2.txt").read_text(encoding="utf-8")
    findings = check_access_vlan("192.0.2.11", ParseShowInterfacesSwitchport(output))
    assert [finding.where for finding in findings] == ["Et0/1", "Et0/3"]
