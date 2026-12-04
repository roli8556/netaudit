"""Tests for netaudit/parsers.py, with saved output from real devices (tests/samples/)."""

from datetime import datetime, timedelta
from pathlib import Path

from netaudit.parsers import ParseShowRunningConfig, ParseShowVersion

SAMPLES = Path(__file__).parent / "samples"


def test_show_version_from_an_iol_switch() -> None:
    """Every fact is read from the lab sample."""
    facts = ParseShowVersion((SAMPLES / "show_version_iol_l2.txt").read_text(encoding="utf-8"))
    assert facts.hostname == "Switch"
    assert facts.version == "17.18.2"
    assert facts.image == "X86_64BI_LINUX_L2-ADVENTERPRISEK9-M"
    assert facts.uptime == timedelta(minutes=56)
    assert facts.config_register == "0x0"
    assert facts.next_config_register is None  # no change pending
    assert facts.last_reload_reason == "Unknown reason"
    assert facts.compiled == datetime(2025, 12, 19, 3, 28)
    assert facts.password_recovery is None  # IOL doesn't print the password-recovery line


def test_show_version_from_classic_ios() -> None:
    """Older IOS writes the version with brackets, like 15.0(2)SE11, and a longer uptime."""
    facts = ParseShowVersion(
        "Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M), Version 15.0(2)SE11, RELEASE SOFTWARE (fc3)\n"
        "Compiled Thu 30-Jan-14 02:04 by prod_rel_team\n"
        "access-1 uptime is 2 years, 3 weeks, 1 day, 4 hours, 5 minutes\n"
        "Last reload reason: power-on\n"
        "Configuration register is 0x2142\n"
    )
    assert facts.hostname == "access-1"
    assert facts.version == "15.0(2)SE11"
    assert facts.image == "C2960-LANBASEK9-M"
    # 2 years (730 days) + 3 weeks (21) + 1 day, and 4 hours + 5 minutes
    assert facts.uptime == timedelta(days=752, minutes=245)
    assert facts.config_register == "0x2142"
    assert facts.last_reload_reason == "power-on"
    assert facts.compiled == datetime(2014, 1, 30, 2, 4)


def test_show_version_with_nothing_found_is_all_none() -> None:
    """Output that isn't show version (or is empty) gives None for every fact, and doesn't raise."""
    for output in ["% Invalid input detected at '^' marker.", ""]:
        facts = ParseShowVersion(output)
        assert facts.hostname is None
        assert facts.version is None
        assert facts.image is None
        assert facts.uptime is None
        assert facts.config_register is None
        assert facts.next_config_register is None
        assert facts.last_reload_reason is None
        assert facts.compiled is None
        assert facts.password_recovery is None


def test_show_version_reads_password_recovery_enabled() -> None:
    """A Catalyst switch prints whether password recovery is on (format from a 2960 in Packet Tracer)."""
    facts = ParseShowVersion(
        "24 FastEthernet interfaces\n"
        "2 Gigabit Ethernet interfaces\n"
        "The password-recovery mechanism is enabled.\n"
        "\n"
        "64K bytes of flash-simulated non-volatile configuration memory.\n"
    )
    assert facts.password_recovery is True


def test_show_version_reads_password_recovery_disabled() -> None:
    """After no service password-recovery the switch prints "disabled"."""
    facts = ParseShowVersion("The password-recovery mechanism is disabled.\n")
    assert facts.password_recovery is False


def test_show_version_reads_password_recovery_in_any_case() -> None:
    """Upper or lower case doesn't matter, as Cisco's wording can differ between releases."""
    facts = ParseShowVersion("The Password-Recovery Mechanism is ENABLED.\n")
    assert facts.password_recovery is True


def test_show_version_refuses_an_invalid_hostname() -> None:
    """The hostname is device text: one that breaks Cisco's rules isn't kept, but the uptime still is."""
    facts = ParseShowVersion("../../evil uptime is 1 hour\n")
    assert facts.hostname is None
    assert facts.uptime == timedelta(hours=1)


def test_show_version_with_windows_line_endings() -> None:
    """A \\r before each line break doesn't end up in the values."""
    facts = ParseShowVersion("Switch uptime is 56 minutes\r\nConfiguration register is 0x2102\r\n")
    assert facts.uptime == timedelta(minutes=56)
    assert facts.config_register == "0x2102"


def test_show_version_uptime_in_singular_and_plural() -> None:
    """"1 year, 1 week" and "3 years, 2 weeks" are both read."""
    assert ParseShowVersion("SW uptime is 1 year, 1 week, 1 hour\n").uptime == timedelta(days=372, hours=1)
    assert ParseShowVersion("SW uptime is 3 years, 2 weeks\n").uptime == timedelta(days=1109)


def test_show_version_with_a_compile_date_in_another_form_is_none() -> None:
    """A date strptime can't read is unknown (None), not an error."""
    assert ParseShowVersion("Compiled Fri 2025-12-19 03:28 by someone\n").compiled is None
    assert ParseShowVersion("Compiled Fri 45-Dec-25 03:28 by someone\n").compiled is None


def test_show_version_reads_a_register_change_pending_until_the_next_reload() -> None:
    """After 'config-register 0x2142' the line shows the current value and the one used at the next boot."""
    facts = ParseShowVersion("Configuration register is 0x0 (will be 0x2142 at next reload)\n")
    assert facts.config_register == "0x0"
    assert facts.next_config_register == "0x2142"


def test_running_config_from_an_iol_switch() -> None:
    """The lab sample: top-level lines with their indented lines, no "!" or header lines, and complete."""
    config = ParseShowRunningConfig((SAMPLES / "show_running_config_iol_l2.txt").read_text(encoding="utf-8"))
    assert config.complete is True
    assert len(config.sections) == 36
    assert config.sections["hostname Switch"] == []
    assert config.sections["interface Ethernet0/2"] == [
        "switchport access vlan 99",
        "switchport mode access",
        "switchport nonegotiate",
    ]
    assert config.sections["line vty 0 4"] == ["login local", "transport input ssh"]
    assert config.sections["crypto pki certificate chain TP-self-signed-1234567"] == [
        "certificate self-signed 01",
        "quit",
    ]
    assert "ip cef" in config.sections  # the device's trailing spaces are gone
    for header in config.sections:
        assert not header.startswith("!")
        assert not header.startswith("Building configuration")
        assert not header.startswith("Current configuration")


def test_running_config_keeps_the_order_and_strips_indented_lines() -> None:
    """Sections come in the device's order, and an indented line loses its spaces on both sides."""
    output = "hostname Switch\ninterface Ethernet0/0\n switchport mode access   \n  description uplink\nend\n"
    config = ParseShowRunningConfig(output)
    assert config.sections == {
        "hostname Switch": [],
        "interface Ethernet0/0": ["switchport mode access", "description uplink"],
    }
    assert list(config.sections) == ["hostname Switch", "interface Ethernet0/0"]


def test_running_config_skips_every_kind_of_comment_line() -> None:
    """A bare "!", one with trailing spaces, a "! text" comment and an indented "!" are all skipped."""
    output = "!\n!         \n! Last configuration change at 11:56:14 UTC\nrouter bgp 65000\n !\n neighbor 192.0.2.1\nend\n"
    config = ParseShowRunningConfig(output)
    assert config.sections == {"router bgp 65000": ["neighbor 192.0.2.1"]}


def test_running_config_without_end_is_not_complete() -> None:
    """Cut-off output: the sections read so far are kept, but complete says the rest may be missing."""
    config = ParseShowRunningConfig("hostname Switch\ninterface Ethernet0/0\n switchport mode access\n")
    assert config.complete is False
    assert config.sections["interface Ethernet0/0"] == ["switchport mode access"]


def test_running_config_end_counts_only_as_a_whole_line() -> None:
    """A line that only starts with "end" is config, not the end of it."""
    config = ParseShowRunningConfig("endpoint-tracking\n")
    assert config.complete is False
    assert "endpoint-tracking" in config.sections


def test_empty_running_config_output() -> None:
    """Nothing at all: no sections, not complete, and no error."""
    config = ParseShowRunningConfig("")
    assert config.sections == {}
    assert config.complete is False
