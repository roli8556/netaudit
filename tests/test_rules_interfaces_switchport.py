"""Tests for netaudit/rules/rules_interfaces_switchport.py. Facts are built from short pieces of show interfaces
switchport, as on a real device, plus the lab sample."""

from pathlib import Path

import pytest

from netaudit.findings import Severity
from netaudit.parsers import ParseShowInterfacesSwitchport
from netaudit.rules.rules_interfaces_switchport import check_dtp

SAMPLES = Path(__file__).parent / "samples"


def switchport(administrative_mode: str, operational_mode: str, negotiation: str) -> ParseShowInterfacesSwitchport:
    """Parsed output for one port, Et0/1, with only the lines check_dtp reads."""
    return ParseShowInterfacesSwitchport(
        "Name: Et0/1\n"
        "Switchport: Enabled\n"
        f"Administrative Mode: {administrative_mode}\n"
        f"Operational Mode: {operational_mode}\n"
        f"Negotiation of Trunking: {negotiation}\n"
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
