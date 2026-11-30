"""Tests for netaudit/rules.py. Facts are built from short pieces of device output, as on a real device."""

from pathlib import Path

import pytest

from netaudit.findings import Severity
from netaudit.parsers import ParseShowVersion
from netaudit.rules import check_config_register, run_rules

SAMPLES = Path(__file__).parent / "samples"


@pytest.mark.parametrize("register", ["0x2142", "0X2142"])
def test_config_register_0x2142_is_a_high_finding(register: str) -> None:
    """Password recovery mode gives one HIGH finding that says how to fix it."""
    facts = ParseShowVersion(f"Configuration register is {register}\n")
    findings = check_config_register("192.0.2.11", facts)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.rule == "config-register"
    assert finding.host_ip == "192.0.2.11"
    assert finding.severity is Severity.HIGH
    assert "0x2142" in finding.problem
    assert "config-register 0x2102" in finding.fix
    assert finding.origin_command == "show version"


@pytest.mark.parametrize("register", ["0x2102", "0x0", "0xF"])
def test_other_config_registers_are_no_finding(register: str) -> None:
    """The normal value, IOL's 0x0 and others aren't this rule's problem."""
    facts = ParseShowVersion(f"Configuration register is {register}\n")
    assert check_config_register("192.0.2.11", facts) == []


def test_unknown_config_register_is_no_finding() -> None:
    """Output without the line gives None, and the rule returns nothing."""
    assert check_config_register("192.0.2.11", ParseShowVersion("")) == []


def test_the_lab_switch_has_no_config_register_finding() -> None:
    """The IOL sample (0x0) is fine."""
    facts = ParseShowVersion((SAMPLES / "show_version_iol_l2.txt").read_text(encoding="utf-8"))
    assert check_config_register("192.0.2.11", facts) == []


def test_run_rules_parses_show_version_and_runs_its_rules() -> None:
    """With show version in the outputs, its rules run and their findings come back."""
    findings = run_rules("192.0.2.11", {"show version": "Configuration register is 0x2142"})
    assert [finding.rule for finding in findings] == ["config-register"]
    assert findings[0].host_ip == "192.0.2.11"


def test_run_rules_without_show_version_finds_nothing() -> None:
    """A rule only runs when the command it needs was collected."""
    assert run_rules("192.0.2.11", {}) == []


def test_run_rules_on_the_lab_switch_finds_nothing() -> None:
    """The IOL sample has no problems the rules know about yet."""
    output = (SAMPLES / "show_version_iol_l2.txt").read_text(encoding="utf-8")
    assert run_rules("192.0.2.11", {"show version": output}) == []


def test_config_register_0x2142_at_the_next_reload_is_a_high_finding() -> None:
    """A pending change to 0x2142 is found before the reload, with its own problem text."""
    facts = ParseShowVersion("Configuration register is 0x0 (will be 0x2142 at next reload)")
    findings = check_config_register("192.0.2.11", facts)
    assert len(findings) == 1
    assert findings[0].severity is Severity.HIGH
    assert "next reload" in findings[0].problem
    assert "config-register 0x2102" in findings[0].fix


def test_config_register_0x2142_now_with_a_fix_pending_is_still_found() -> None:
    """Already set back to 0x2102 for the next boot, but the device is in recovery mode until then."""
    facts = ParseShowVersion("Configuration register is 0x2142 (will be 0x2102 at next reload)")
    findings = check_config_register("192.0.2.11", facts)
    assert len(findings) == 1
    assert "next reload" not in findings[0].problem


def test_config_register_change_to_a_normal_value_is_no_finding() -> None:
    """A pending change to 0x2102 isn't a problem."""
    facts = ParseShowVersion("Configuration register is 0x0 (will be 0x2102 at next reload)")
    assert check_config_register("192.0.2.11", facts) == []
