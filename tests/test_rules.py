"""Tests for netaudit/rules.py. Facts are built from short pieces of device output, as on a real device."""

from datetime import datetime, timedelta
from pathlib import Path

import pytest

from netaudit.advisories import Advisory, read_advisory
from netaudit.findings import Severity
from netaudit.parsers import ParseShowVersion
from netaudit.rules import (
    check_config_register,
    check_known_vulnerabilities,
    check_password_recovery,
    check_reload_reason,
    check_software_age,
    check_uptime,
    run_rules,
)

SAMPLES = Path(__file__).parent / "samples"
# A fixed "now" for every rule that compares dates, so the tests give the same answer on any day.
# The IOL sample was compiled 19-Dec-25 03:28: about 5 months before this.
NOW = datetime(2026, 5, 1, 12, 0)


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
    findings = run_rules("192.0.2.11", {"show version": "SW uptime is 3 years, 1 week\n"}, None, NOW)
    assert [finding.rule for finding in findings] == ["uptime"]


def compiled_facts(days_before_now: int) -> ParseShowVersion:
    """Facts from show version lines with a version and an image compiled this many days before NOW."""
    compiled = NOW - timedelta(days=days_before_now)
    return ParseShowVersion(
        "Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M), Version 15.2(7)E3, RELEASE SOFTWARE (fc2)\n"
        f"Compiled Wed {compiled:%d-%b-%y %H:%M} by prod_rel_team\n"
    )


@pytest.mark.parametrize(
    ("days", "severity"),
    [
        (366, Severity.LOW),
        (2 * 365, Severity.LOW),  # exactly 2 years is not yet more than 2 years
        (2 * 365 + 1, Severity.MEDIUM),
        (3 * 365 + 1, Severity.HIGH),
        (10 * 365, Severity.HIGH),
    ],
)
def test_old_software_is_a_finding(days: int, severity: Severity) -> None:
    """More than 1 year old is LOW, 2 years MEDIUM, 3 years HIGH."""
    findings = check_software_age("192.0.2.11", compiled_facts(days), NOW)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.rule == "software-age"
    assert finding.severity is severity
    assert f"{days} days ago" in finding.problem
    assert "IOS 15.2(7)E3 was compiled on" in finding.problem
    assert finding.origin_command == "show version"


@pytest.mark.parametrize("days", [0, 100, 365])
def test_software_up_to_a_year_old_is_no_finding(days: int) -> None:
    """Up to and including exactly 1 year: no finding."""
    assert check_software_age("192.0.2.11", compiled_facts(days), NOW) == []


def test_software_compiled_after_now_is_no_finding() -> None:
    """A build date in the future means a wrong clock somewhere: no finding, not a crash."""
    assert check_software_age("192.0.2.11", compiled_facts(-30), NOW) == []


def test_unknown_compile_date_is_no_finding() -> None:
    """No "Compiled" line: unknown, so no finding."""
    assert check_software_age("192.0.2.11", version_facts("15.2(7)E3"), NOW) == []


def test_the_lab_switch_software_is_not_old() -> None:
    """The IOL sample, compiled 19-Dec-25, is about 5 months old at NOW."""
    lab = ParseShowVersion((SAMPLES / "show_version_iol_l2.txt").read_text(encoding="utf-8"))
    assert check_software_age("192.0.2.11", lab, NOW) == []


def test_run_rules_runs_the_software_age_rule_with_its_now() -> None:
    """run_rules passes its now on: the same output is old at one time and not at another."""
    output = "Compiled Mon 01-Mar-21 10:00 by prod_rel_team\n"
    assert [finding.rule for finding in run_rules("192.0.2.11", {"show version": output}, None, NOW)] == [
        "software-age"
    ]
    assert run_rules("192.0.2.11", {"show version": output}, None, datetime(2021, 6, 1)) == []


def test_password_recovery_enabled_is_a_medium_finding() -> None:
    """The line says enabled: one MEDIUM finding, and the fix disables it after a backup."""
    facts = ParseShowVersion("The password-recovery mechanism is enabled.\n")
    findings = check_password_recovery("192.0.2.11", facts)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.rule == "password-recovery"
    assert finding.host_ip == "192.0.2.11"
    assert finding.severity is Severity.MEDIUM
    assert " no service password-recovery" in finding.fix.splitlines()
    assert "backup" in finding.fix
    assert finding.origin_command == "show version"


@pytest.mark.parametrize("line", ["The password-recovery mechanism is disabled.\n", ""])
def test_password_recovery_disabled_or_unknown_is_no_finding(line: str) -> None:
    """Disabled (False) or no line at all (None, e.g. IOL): no finding."""
    assert check_password_recovery("192.0.2.11", ParseShowVersion(line)) == []


def test_run_rules_runs_the_password_recovery_rule() -> None:
    """run_rules includes the new rule for show version."""
    output = "The password-recovery mechanism is enabled.\n"
    findings = run_rules("192.0.2.11", {"show version": output}, None, NOW)
    assert [finding.rule for finding in findings] == ["password-recovery"]


@pytest.mark.parametrize(
    "reason, severity",
    [
        ("Power failure", Severity.LOW),
        ("Stack Merge due to Incompatibility", Severity.LOW),
        ("Critical software exception", Severity.MEDIUM),
        ("bus error at PC 0x1234ABCD", Severity.MEDIUM),  # "error" alone: a software crash
        ("abort at PC 0x1234ABCD", Severity.MEDIUM),
        ("SIGSEGV", Severity.MEDIUM),
        ("WATCHDOG TIMEOUT", Severity.MEDIUM),  # any case
        ("Fan failure", Severity.HIGH),
        ("ECC uncorrectable error", Severity.HIGH),
    ],
)
def test_an_unplanned_reload_is_a_finding_by_its_reason(reason: str, severity: Severity) -> None:
    """A reason with a word from RELOAD_REASON_WORDS gives one finding of that level, naming the reason."""
    facts = ParseShowVersion(f"Last reload reason: {reason}\n")
    findings = check_reload_reason("192.0.2.11", facts)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.rule == "reload-reason"
    assert finding.host_ip == "192.0.2.11"
    assert finding.severity is severity
    assert reason in finding.problem
    assert "show environment" in finding.fix
    assert finding.origin_command == "show version"


@pytest.mark.parametrize(
    "reason",
    [
        "Hardware Error",  # "error" is MEDIUM, "hardware error" HIGH
        "break/abort has occurred",  # "abort" is MEDIUM, "break" HIGH: someone sent a break on the console
    ],
)
def test_a_reason_matching_two_levels_gets_the_highest(reason: str) -> None:
    """The levels are checked LOW to MEDIUM to HIGH, and the last match decides."""
    facts = ParseShowVersion(f"Last reload reason: {reason}\n")
    assert check_reload_reason("192.0.2.11", facts)[0].severity is Severity.HIGH


@pytest.mark.parametrize(
    "line",
    [
        "Last reload reason: Reload Command\n",
        "Last reload reason: power-on\n",
        "Last reload reason: Unknown reason\n",  # IOL always says this
        "",  # no line: None
    ],
)
def test_a_planned_or_unknown_reload_is_no_finding(line: str) -> None:
    """Normal reasons, "Unknown reason" and no reason at all give nothing."""
    assert check_reload_reason("192.0.2.11", ParseShowVersion(line)) == []


def test_run_rules_runs_the_reload_reason_rule() -> None:
    """run_rules includes the reload reason rule for show version."""
    output = "Last reload reason: Critical software exception\n"
    findings = run_rules("192.0.2.11", {"show version": output}, None, NOW)
    assert [finding.rule for finding in findings] == ["reload-reason"]


def version_facts(version: str) -> ParseShowVersion:
    """Facts from the first line of show version, with the given version."""
    return ParseShowVersion(f"Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M), Version {version}, RELEASE\n")


def make_advisory(
    affected: dict[str, list[str]],
    severity: str | None = "HIGH",
    cvss: float | None = 7.4,
    cves: list[str] | None = None,
    conditions: str | None = None,
) -> Advisory:
    """An Advisory with made-up text, so a test only sets what it is about."""
    if cves is None:
        cves = ["CVE-2026-20004"]
    return Advisory(
        id="cisco-sa-test-ABCD1234",
        title="Test Vulnerability",
        url="https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-test-ABCD1234",
        cves=cves,
        cvss=cvss,
        severity=severity,
        affected=affected,
        conditions=conditions,
    )


def test_an_affected_ios_xe_version_is_a_finding() -> None:
    """The version is in an IOS XE list: one finding naming the advisory, the CVE and the score."""
    advisory = make_advisory({"Cisco IOS XE Software": ["16.9.1", "17.3.8a"]})
    findings = check_known_vulnerabilities("192.0.2.11", version_facts("16.9.1"), [advisory])
    assert len(findings) == 1
    finding = findings[0]
    assert finding.rule == "known-vulnerability"
    assert finding.host_ip == "192.0.2.11"
    assert finding.severity is Severity.HIGH
    assert "16.9.1" in finding.problem
    assert "cisco-sa-test-ABCD1234" in finding.problem
    assert "CVE-2026-20004, CVSS 7.4 HIGH" in finding.problem
    assert "listed as affected" in finding.problem
    assert "conditions (model, enabled features) were not checked" in finding.problem
    assert advisory.url in finding.fix
    assert finding.origin_command == "show version"


def test_cisco_conditions_come_first_in_the_fix() -> None:
    """With conditions, the fix shows them indented under a heading (after an empty line, so it stands out),
    then what to do if it applies."""
    conditions = "Affects the following Cisco products:\nCatalyst 9200 Series Switches"
    advisory = make_advisory({"Cisco IOS XE Software": ["16.9.1"]}, conditions=conditions)
    finding = check_known_vulnerabilities("192.0.2.11", version_facts("16.9.1"), [advisory])[0]
    lines = finding.fix.splitlines()
    assert lines[:4] == [
        "",
        "CHECK WHETHER THE VULNERABILITY APPLIES TO THIS DEVICE:",
        "  Affects the following Cisco products:",
        "  Catalyst 9200 Series Switches",
    ]
    assert lines[4].startswith("If it applies: upgrade")
    assert lines[4].endswith(advisory.url)
    assert len(lines) == 5


def test_without_conditions_the_fix_is_only_what_to_do() -> None:
    """No conditions in the advisory: no heading, just the one line."""
    advisory = make_advisory({"Cisco IOS XE Software": ["16.9.1"]})
    finding = check_known_vulnerabilities("192.0.2.11", version_facts("16.9.1"), [advisory])[0]
    assert finding.fix.splitlines() == [
        "If it applies: upgrade to a release Cisco lists as fixed (Cisco Software Checker), or apply the "
        f"workaround in the advisory: {advisory.url}"
    ]


def test_an_affected_classic_ios_version_is_a_finding() -> None:
    """Classic IOS is the family "IOS" in Cisco's files, with versions like 15.2(7)E3."""
    advisory = make_advisory({"IOS": ["15.2(7)E2", "15.2(7)E3"]})
    assert len(check_known_vulnerabilities("192.0.2.11", version_facts("15.2(7)E3"), [advisory])) == 1


@pytest.mark.parametrize(
    "family",
    ["Cisco Adaptive Security Appliance (ASA) Software", "Cisco NX-OS Software", "Cisco IOS XR Software"],
)
def test_the_same_version_in_another_product_is_no_finding(family: str) -> None:
    """Only IOS families are compared: not ASA, not NX-OS, and not IOS XR, though its name contains IOS."""
    advisory = make_advisory({family: ["16.9.1"]})
    assert check_known_vulnerabilities("192.0.2.11", version_facts("16.9.1"), [advisory]) == []


def test_a_version_that_only_starts_the_same_is_no_finding() -> None:
    """16.9.10 is not 16.9.1: the match is exact."""
    advisory = make_advisory({"Cisco IOS XE Software": ["16.9.1"]})
    assert check_known_vulnerabilities("192.0.2.11", version_facts("16.9.10"), [advisory]) == []


def test_an_unknown_version_is_no_finding() -> None:
    """Output without a version line: nothing to compare."""
    advisory = make_advisory({"Cisco IOS XE Software": ["16.9.1"]})
    assert check_known_vulnerabilities("192.0.2.11", ParseShowVersion(""), [advisory]) == []


def test_no_advisories_is_no_finding() -> None:
    """An empty index: nothing to find."""
    assert check_known_vulnerabilities("192.0.2.11", version_facts("16.9.1"), []) == []


def test_two_families_listing_the_version_are_one_finding() -> None:
    """One advisory is one finding, even if two of its families list the version."""
    advisory = make_advisory({"IOS": ["15.2(7)E3"], "Cisco IOS XE Software": ["15.2(7)E3"]})
    assert len(check_known_vulnerabilities("192.0.2.11", version_facts("15.2(7)E3"), [advisory])) == 1


def test_each_affected_advisory_is_its_own_finding() -> None:
    """Two advisories list the version, one doesn't: two findings."""
    advisories = [
        make_advisory({"Cisco IOS XE Software": ["16.9.1"]}),
        make_advisory({"Cisco IOS XE Software": ["17.3.8a"]}),
        make_advisory({"Cisco IOS XE Software": ["16.9.1", "16.9.2"]}),
    ]
    assert len(check_known_vulnerabilities("192.0.2.11", version_facts("16.9.1"), advisories)) == 2


@pytest.mark.parametrize(
    ("cisco", "ours"),
    [
        ("CRITICAL", Severity.HIGH),
        ("HIGH", Severity.HIGH),
        ("MEDIUM", Severity.MEDIUM),
        ("LOW", Severity.LOW),
        (None, Severity.MEDIUM),
    ],
)
def test_cisco_severity_becomes_ours(cisco: str | None, ours: Severity) -> None:
    """CRITICAL counts as HIGH; no score at all is MEDIUM."""
    cvss = None if cisco is None else 5.0
    advisory = make_advisory({"IOS": ["15.2(7)E3"]}, severity=cisco, cvss=cvss)
    finding = check_known_vulnerabilities("192.0.2.11", version_facts("15.2(7)E3"), [advisory])[0]
    assert finding.severity is ours


def test_no_cve_and_no_score_are_said_in_the_problem() -> None:
    """An advisory without CVEs or a score still gives a finding that says so."""
    advisory = make_advisory({"IOS": ["15.2(7)E3"]}, severity=None, cvss=None, cves=[])
    finding = check_known_vulnerabilities("192.0.2.11", version_facts("15.2(7)E3"), [advisory])[0]
    assert "(no CVE listed, no CVSS score)" in finding.problem


def test_the_real_ios_xe_advisory_and_the_lab_version() -> None:
    """With the real sample: 16.9.1 is affected, the lab's 17.18.2 (from the IOL sample) is not."""
    advisory = read_advisory(SAMPLES / "csaf" / "cisco-sa-iosxe-tls-dos-tvgldezl.json")
    assert len(check_known_vulnerabilities("192.0.2.11", version_facts("16.9.1"), [advisory])) == 1
    lab = ParseShowVersion((SAMPLES / "show_version_iol_l2.txt").read_text(encoding="utf-8"))
    assert lab.version == "17.18.2"
    assert check_known_vulnerabilities("192.0.2.11", lab, [advisory]) == []


def test_run_rules_checks_known_vulnerabilities_with_advisory_data() -> None:
    """With a list of advisories, run_rules runs the vulnerability rule too."""
    advisory = make_advisory({"IOS": ["15.2(7)E3"]})
    output = "Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M), Version 15.2(7)E3, RELEASE"
    findings = run_rules("192.0.2.11", {"show version": output}, [advisory], NOW)
    assert [finding.rule for finding in findings] == ["known-vulnerability"]


def test_run_rules_without_advisory_data_skips_the_vulnerability_rule() -> None:
    """None means no advisory data was downloaded: the rule doesn't run (and doesn't crash)."""
    output = "Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M), Version 15.2(7)E3, RELEASE"
    assert run_rules("192.0.2.11", {"show version": output}, None, NOW) == []
