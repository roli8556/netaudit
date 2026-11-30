"""Tests for netaudit/rules.py. Facts are built from short pieces of device output, as on a real device."""

from pathlib import Path

import pytest

from netaudit.findings import Severity
from netaudit.parsers import ParseShowVersion
from netaudit.rules import check_config_register, check_uptime, run_rules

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
    """A pending change to 0x2142 is found before the reload: the same one finding as 0x2142 now."""
    facts = ParseShowVersion("Configuration register is 0x0 (will be 0x2142 at next reload)")
    findings = check_config_register("192.0.2.11", facts)
    assert len(findings) == 1
    assert findings[0].severity is Severity.HIGH
    assert findings[0].rule == "config-register"
    assert "config-register 0x2102" in findings[0].fix


def test_config_register_0x2142_now_with_a_fix_pending_is_still_found() -> None:
    """Already set back to 0x2102 for the next boot, but the device is in recovery mode until then."""
    facts = ParseShowVersion("Configuration register is 0x2142 (will be 0x2102 at next reload)")
    findings = check_config_register("192.0.2.11", facts)
    assert len(findings) == 1


def test_config_register_change_to_a_normal_value_is_no_finding() -> None:
    """A pending change to 0x2102 isn't a problem."""
    facts = ParseShowVersion("Configuration register is 0x0 (will be 0x2102 at next reload)")
    assert check_config_register("192.0.2.11", facts) == []


def uptime_facts(days: int, compiled_line: str = "") -> ParseShowVersion:
    """Facts for a device that has been up this many days, from a short piece of show version."""
    return ParseShowVersion(f"{compiled_line}SW uptime is {days} days, 3 hours\n")


@pytest.mark.parametrize(
    "days, severity",
    [(183, Severity.LOW), (365, Severity.LOW), (366, Severity.MEDIUM), (730, Severity.MEDIUM), (731, Severity.HIGH)],
)
def test_long_uptime_is_a_finding_by_how_long(days: int, severity: Severity) -> None:
    """Longer than 6 months is LOW, longer than 1 year MEDIUM, longer than 2 years HIGH."""
    findings = check_uptime("192.0.2.11", uptime_facts(days))
    assert len(findings) == 1
    assert findings[0].rule == "uptime"
    assert findings[0].severity is severity
    assert f"up for {days} days" in findings[0].problem
    assert findings[0].origin_command == "show version"


@pytest.mark.parametrize("days", [0, 100, 182])
def test_short_uptime_is_no_finding(days: int) -> None:
    """Up to 6 months is fine."""
    assert check_uptime("192.0.2.11", uptime_facts(days)) == []


def test_uptime_finding_says_when_the_image_was_compiled() -> None:
    """The compile date is in the message, or "unknown" without it."""
    with_date = uptime_facts(400, "Compiled Thu 30-Jan-14 02:04 by prod_rel_team\n")
    assert "compiled 2014-01-30" in check_uptime("192.0.2.11", with_date)[0].problem
    assert "compiled unknown" in check_uptime("192.0.2.11", uptime_facts(400))[0].problem


def test_unknown_uptime_is_no_finding() -> None:
    """No uptime line, no finding."""
    assert check_uptime("192.0.2.11", ParseShowVersion("")) == []


def test_run_rules_runs_the_uptime_rule_too() -> None:
    """A long-running device gets an uptime finding from run_rules."""
    findings = run_rules("192.0.2.11", {"show version": "SW uptime is 3 years, 1 week\n"})
    assert [finding.rule for finding in findings] == ["uptime"]
