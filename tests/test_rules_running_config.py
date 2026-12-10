"""Tests for netaudit/rules/rules_running_config.py. Configs are short pieces of show running-config, as on a
real device, plus the sanitized lab sample."""

from pathlib import Path

import pytest

from netaudit.findings import Severity
from netaudit.parsers import ParseShowRunningConfig
from netaudit.rules.rules_running_config import check_bpdu_guard_enabled

SAMPLES = Path(__file__).parent / "samples"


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
