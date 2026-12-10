"""Tests for netaudit/rules/rules_running_config.py. Configs are short pieces of show running-config, as on a
real device, plus the sanitized lab sample."""

from pathlib import Path

import pytest

from netaudit.findings import Severity
from netaudit.parsers import ParseShowRunningConfig
from netaudit.rules.rules_running_config import (
    check_bpdu_guard_enabled,
    check_running_config_complete,
    run_running_config_rules,
)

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
