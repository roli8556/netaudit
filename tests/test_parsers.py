"""Tests for netaudit/parsers.py, with saved output from real devices (tests/samples/)."""

from pathlib import Path

from netaudit.parsers import ShowVersion

SAMPLES = Path(__file__).parent / "samples"


def test_show_version_from_an_iol_switch() -> None:
    """Every fact is read from the lab sample."""
    output = (SAMPLES / "show_version_iol_l2.txt").read_text(encoding="utf-8")
    assert ShowVersion.parse(output) == ShowVersion(
        hostname="Switch",
        version="17.18.2",
        image="X86_64BI_LINUX_L2-ADVENTERPRISEK9-M",
        uptime="56 minutes",
        config_register="0x0",
    )


def test_show_version_from_classic_ios() -> None:
    """Older IOS writes the version with brackets, like 15.0(2)SE11, and a longer uptime."""
    output = (
        "Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M), Version 15.0(2)SE11, RELEASE SOFTWARE (fc3)\n"
        "access-1 uptime is 2 years, 3 weeks, 1 day, 4 hours, 5 minutes\n"
        "Configuration register is 0xF\n"
    )
    assert ShowVersion.parse(output) == ShowVersion(
        hostname="access-1",
        version="15.0(2)SE11",
        image="C2960-LANBASEK9-M",
        uptime="2 years, 3 weeks, 1 day, 4 hours, 5 minutes",
        config_register="0xF",
    )


def test_show_version_with_nothing_found_is_all_none() -> None:
    """Output that isn't show version (or is empty) gives None for every fact, and doesn't raise."""
    assert ShowVersion.parse("% Invalid input detected at '^' marker.") == ShowVersion(None, None, None, None, None)
    assert ShowVersion.parse("") == ShowVersion(None, None, None, None, None)


def test_show_version_refuses_an_invalid_hostname() -> None:
    """The hostname is device text: one that breaks Cisco's rules isn't kept, but the uptime still is."""
    facts = ShowVersion.parse("../../evil uptime is 1 hour\n")
    assert facts.hostname is None
    assert facts.uptime == "1 hour"


def test_show_version_with_windows_line_endings() -> None:
    """A \\r before each line break doesn't end up in the values."""
    output = "Switch uptime is 56 minutes\r\nConfiguration register is 0x2102\r\n"
    facts = ShowVersion.parse(output)
    assert facts.uptime == "56 minutes"
    assert facts.config_register == "0x2102"
