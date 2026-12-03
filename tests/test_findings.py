"""Tests for netaudit/findings.py."""

import pytest

from netaudit.findings import Finding, Severity


def test_finding_keeps_what_it_is_given() -> None:
    """Every field is stored as given."""
    finding = Finding(
        rule="config-register",
        host_ip="192.0.2.11",
        severity=Severity.MEDIUM,
        problem="The configuration register is 0x2142, not 0x2102",
        fix="config-register 0x2102",
        where="Ethernet0/1",
    )
    assert finding.rule == "config-register"
    assert finding.host_ip == "192.0.2.11"
    assert finding.severity is Severity.MEDIUM
    assert finding.problem == "The configuration register is 0x2142, not 0x2102"
    assert finding.fix == "config-register 0x2102"
    assert finding.where == "Ethernet0/1"


def test_finding_for_the_whole_device_has_no_where() -> None:
    """where defaults to "", meaning the whole device."""
    finding = Finding(rule="r", host_ip="192.0.2.11", severity=Severity.LOW, problem="p", fix="f")
    assert finding.where == ""


def test_finding_fields_must_be_named() -> None:
    """kw_only: Finding("r", "192.0.2.11", ...) is refused, so fields can't be swapped by position."""
    with pytest.raises(TypeError):
        Finding("r", "192.0.2.11", Severity.LOW, "p", "f")  # type: ignore[misc]


def test_severity_levels() -> None:
    """The four levels, from least to most serious."""
    assert [severity.value for severity in Severity] == ["INFO", "LOW", "MEDIUM", "HIGH"]


def test_finding_origin_command_defaults_to_empty() -> None:
    """origin_command is "" unless the rule says which command's data it checked."""
    finding = Finding(rule="r", host_ip="192.0.2.11", severity=Severity.LOW, problem="p", fix="f")
    assert finding.origin_command == ""
    named = Finding(
        rule="r", host_ip="192.0.2.11", severity=Severity.LOW, problem="p", fix="f", origin_command="show version"
    )
    assert named.origin_command == "show version"
