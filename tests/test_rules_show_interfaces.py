"""Tests for netaudit/rules/rules_show_interfaces.py. Facts are built from short pieces of show interfaces, in
Cisco's format, plus the lab sample."""

from pathlib import Path

import pytest

from netaudit.findings import Severity
from netaudit.parsers import ParseShowInterfaces
from netaudit.rules.rules_show_interfaces import check_unused_port_not_shutdown

SAMPLES = Path(__file__).parent / "samples"


def test_port_with_nothing_connected_is_a_medium_finding() -> None:
    """Down with "(notconnect)": not shut down, nothing plugged in."""
    facts = ParseShowInterfaces("GigabitEthernet1/0/2 is down, line protocol is down (notconnect) \n")
    findings = check_unused_port_not_shutdown("192.0.2.11", facts)
    assert [(finding.where, finding.severity) for finding in findings] == [("GigabitEthernet1/0/2", Severity.MEDIUM)]
    assert findings[0].rule == "unused-port-not-shutdown"
    assert "interface GigabitEthernet1/0/2\n shutdown\n" in findings[0].fix


@pytest.mark.parametrize(
    "first_line",
    [
        "GigabitEthernet1/0/1 is up, line protocol is up (connected) ",  # in use
        "GigabitEthernet1/0/4 is administratively down, line protocol is down (disabled) ",  # shut down
        "GigabitEthernet1/0/3 is down, line protocol is down (err-disabled) ",  # shut by a protection
        "Vlan99 is up, line protocol is up , Autostate Enabled",  # an SVI: no state in brackets
    ],
)
def test_ports_in_use_shut_down_or_not_physical_are_no_finding(first_line: str) -> None:
    """Connected, shut down, err-disabled or an SVI: nothing to report."""
    assert check_unused_port_not_shutdown("192.0.2.11", ParseShowInterfaces(first_line + "\n")) == []


def test_each_unused_port_is_its_own_finding() -> None:
    """Two unused ports and a connected one: two findings, in output order."""
    facts = ParseShowInterfaces(
        "GigabitEthernet1/0/1 is up, line protocol is up (connected) \n"
        "GigabitEthernet1/0/2 is down, line protocol is down (notconnect) \n"
        "GigabitEthernet1/0/3 is down, line protocol is down (notconnect) \n"
    )
    findings = check_unused_port_not_shutdown("192.0.2.11", facts)
    assert [finding.where for finding in findings] == ["GigabitEthernet1/0/2", "GigabitEthernet1/0/3"]


def test_lab_sample_ports_are_all_connected() -> None:
    """On SW1 all four ports are up (connected): no finding."""
    output = (SAMPLES / "show_interfaces_iol_l2.txt").read_text(encoding="utf-8")
    assert check_unused_port_not_shutdown("192.0.2.11", ParseShowInterfaces(output)) == []
