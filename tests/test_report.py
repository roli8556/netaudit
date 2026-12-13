"""Tests for netaudit/report.py. Scans and findings are built by hand, and the export time is fixed, so the
report text is the same on every run."""

from datetime import datetime

import pytest

from netaudit.findings import Finding, Severity
from netaudit.report import host_name, make_printable, report_text
from netaudit.scans.scans import StaticScan

SCANNED = datetime(2026, 12, 13, 14, 2, 11)
EXPORTED = datetime(2026, 12, 13, 15, 30, 0)


def finding(host_ip: str, severity: Severity, rule: str, where: str = "") -> Finding:
    """A finding with a short problem and a two-line fix."""
    return Finding(
        rule=rule,
        host_ip=host_ip,
        severity=severity,
        problem=f"{rule} problem.",
        fix="configure terminal\nend",
        where=where,
    )


def checked_scan(findings: list[Finding], errors: dict[str, str] | None = None) -> StaticScan:
    """A checked StaticScan with data for 192.0.2.11 and 192.0.2.9, the given findings and connect errors."""
    scan = StaticScan(performed_at=SCANNED, outputs={"192.0.2.11": {}, "192.0.2.9": {}})
    if errors is not None:
        scan.errors = errors
    scan.findings = findings
    return scan


def test_small_report_in_full() -> None:
    """One host with a finding, one without, one not reached: the whole text, so a layout change is noticed."""
    scan = checked_scan(
        [finding("192.0.2.11", Severity.HIGH, "http-server")],
        errors={"192.0.2.13": "Timed out"},
    )
    text = report_text(scan, "Lab", {"192.0.2.11": "SW1", "192.0.2.9": None}, EXPORTED, True)
    assert text == (
        "netaudit report\n"
        "Project:  Lab\n"
        "Scan:     2026-12-13 14:02:11 (StaticScan)\n"
        "Exported: 2026-12-13 15:30:00\n"
        "\n"
        "Summary\n"
        "  Hosts checked: 2\n"
        "    192.0.2.9 -\n"
        "    192.0.2.11 SW1\n"
        "  Not reached: 1\n"
        "    192.0.2.13: Timed out\n"
        "  Findings: 1 finding: 1 HIGH\n"
        "\n"
        "192.0.2.9 -  (0 findings)\n"
        "  No findings.\n"
        "\n"
        "192.0.2.11 SW1  (1 findings)\n"
        "  [HIGH] http-server\n"
        "    http-server problem.\n"
        "    Fix:\n"
        "      configure terminal\n"
        "      end\n"
    )


def test_findings_within_a_host_are_worst_first() -> None:
    """Whatever order the scan holds them in, a host's findings come HIGH, MEDIUM, LOW, INFO."""
    scan = checked_scan(
        [
            finding("192.0.2.11", Severity.INFO, "info-rule"),
            finding("192.0.2.11", Severity.LOW, "low-rule"),
            finding("192.0.2.11", Severity.HIGH, "high-rule"),
            finding("192.0.2.11", Severity.MEDIUM, "medium-rule"),
        ]
    )
    text = report_text(scan, "Lab", {}, EXPORTED, True)
    positions = [text.index(rule) for rule in ("high-rule", "medium-rule", "low-rule", "info-rule")]
    assert positions == sorted(positions)


def test_where_is_shown_when_set() -> None:
    """A finding on a port names it after the rule; one on the whole device doesn't."""
    scan = checked_scan(
        [finding("192.0.2.11", Severity.MEDIUM, "dtp", where="Et0/1"), finding("192.0.2.11", Severity.LOW, "x")]
    )
    text = report_text(scan, "Lab", {}, EXPORTED, True)
    assert "  [MEDIUM] dtp  Et0/1\n" in text
    assert "  [LOW] x\n" in text


@pytest.mark.parametrize("advisories_checked, shown", [(False, True), (True, False)])
def test_unchecked_vulnerabilities_are_mentioned_only_when_true(advisories_checked: bool, shown: bool) -> None:
    """Without advisory data the summary says known vulnerabilities were not checked."""
    text = report_text(checked_scan([]), "Lab", {}, EXPORTED, advisories_checked)
    assert ("Known vulnerabilities: not checked" in text) is shown


def test_device_text_cannot_fake_lines() -> None:
    """A line break or escape character in a finding or an error is shown as its code, not obeyed."""
    scan = checked_scan(
        [finding("192.0.2.11", Severity.LOW, "x", where="Et0/1\n  [HIGH] fake\x1b[2J")],
        errors={"192.0.2.13": "refused\nNot reached: 0"},
    )
    text = report_text(scan, "Lab", {"192.0.2.11": "SW1"}, EXPORTED, True)
    assert "\x1b" not in text
    assert "\n  [HIGH] fake" not in text
    assert "\nNot reached: 0" not in text
    assert "Et0/1\\n  [HIGH] fake\\x1b[2J" in text


def test_host_name_is_the_projects_name_or_a_dash() -> None:
    """A known name, a name not read yet (None), and a host not in the project."""
    hostnames = {"192.0.2.11": "SW1", "192.0.2.12": None}
    assert host_name("192.0.2.11", hostnames) == "SW1"
    assert host_name("192.0.2.12", hostnames) == "-"
    assert host_name("192.0.2.13", hostnames) == "-"


@pytest.mark.parametrize("text, expected", [("SW1", "SW1"), ("a\nb", "a\\nb"), ("\x1b[2J", "\\x1b[2J")])
def test_make_printable_escapes_control_characters(text: str, expected: str) -> None:
    """Printable text stays as it is; a line break or escape becomes its code."""
    assert make_printable(text) == expected
