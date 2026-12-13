"""Tests for netaudit/parsers.py, with saved output from real devices (tests/samples/)."""

from datetime import datetime, timedelta
from pathlib import Path

from netaudit.parsers import (
    CdpLink,
    ParseShowCdpNeighborsDetail,
    ParseShowInterfaces,
    ParseShowInterfacesSwitchport,
    ParseShowRunningConfig,
    ParseShowSpanningTree,
    ParseShowVersion,
    ParseShowVlan,
    ParseShowPrivilege,
    ParseShowVtpStatus,
    StpPort,
    Vlan,
)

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
    """The lab sample: top-level lines with their indented lines, no "!", header or "end" lines."""
    config = ParseShowRunningConfig((SAMPLES / "show_running_config_iol_l2.txt").read_text(encoding="utf-8"))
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
    assert "end" not in config.sections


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


def test_empty_running_config_output() -> None:
    """Nothing at all: no sections, and no error."""
    config = ParseShowRunningConfig("")
    assert config.sections == {}


def test_running_config_sample_is_complete() -> None:
    """The sample ends with "end"."""
    output = (SAMPLES / "show_running_config_iol_l2.txt").read_text(encoding="utf-8")
    assert ParseShowRunningConfig(output).complete is True


def test_running_config_cut_off_is_not_complete() -> None:
    """Everything up to the last interface, then the output stops: not complete, sections still read."""
    output = (SAMPLES / "show_running_config_iol_l2.txt").read_text(encoding="utf-8")
    cut = output[: output.index("interface Vlan99")]
    config = ParseShowRunningConfig(cut)
    assert config.complete is False
    assert "interface Ethernet0/0" in config.sections


def test_running_config_empty_output_is_not_complete() -> None:
    """Nothing received: not complete."""
    assert ParseShowRunningConfig("").complete is False


def test_running_config_refused_is_not_complete() -> None:
    """A refusal by command authorization isn't a config: no "end" line."""
    assert ParseShowRunningConfig("Command authorization failed.\n").complete is False


def test_running_config_top_level_line_starting_with_end_is_kept() -> None:
    """Only the exact "end" line is the end: a made-up "endpoint-test" line stays a section."""
    config = ParseShowRunningConfig("endpoint-test\n x\nend\n")
    assert config.sections == {"endpoint-test": ["x"]}
    assert config.complete is True


def test_empty_interfaces_switchport_output() -> None:
    """A device without switch ports (a router) prints nothing: no ports, no error."""
    assert ParseShowInterfacesSwitchport("").ports == {}


# Two ports in the form IOS prints them (shortened): an access port and a trunk formed through DTP.
SWITCHPORT_OUTPUT = (
    "Name: Et0/0\n"
    "Switchport: Enabled\n"
    "Administrative Mode: static access\n"
    "Operational Mode: static access\n"
    "Negotiation of Trunking: Off\n"
    "Access Mode VLAN: 99 (VLAN0099)\n"
    "\n"
    "Name: Et0/1\n"
    "Switchport: Enabled\n"
    "Administrative Mode: dynamic desirable\n"
    "Operational Mode: trunk\n"
    "Negotiation of Trunking: On\n"
    "Trunking VLANs Enabled: ALL\n"
)


def test_interfaces_switchport_reads_each_port_and_its_fields() -> None:
    """Every "Name:" line starts a port; the "Key: Value" lines after it are its fields."""
    ports = ParseShowInterfacesSwitchport(SWITCHPORT_OUTPUT).ports
    assert list(ports) == ["Et0/0", "Et0/1"]
    assert ports["Et0/0"]["Administrative Mode"] == "static access"
    assert ports["Et0/0"]["Access Mode VLAN"] == "99 (VLAN0099)"
    assert ports["Et0/1"] == {
        "Switchport": "Enabled",
        "Administrative Mode": "dynamic desirable",
        "Operational Mode": "trunk",
        "Negotiation of Trunking": "On",
        "Trunking VLANs Enabled": "ALL",
    }


def test_interfaces_switchport_with_windows_line_endings() -> None:
    """splitlines also splits on \\r\\n, so no value ends in \\r."""
    ports = ParseShowInterfacesSwitchport(SWITCHPORT_OUTPUT.replace("\n", "\r\n")).ports
    assert ports["Et0/1"]["Administrative Mode"] == "dynamic desirable"


def test_interfaces_switchport_skips_lines_without_a_key() -> None:
    """The rest of a long VLAN list has no ": ", so it is skipped; the value keeps only its first line."""
    output = "Name: Gi1/0/1\nTrunking VLANs Enabled: 1-10,20,30,\n     40-50\nProtected: false\n"
    assert ParseShowInterfacesSwitchport(output).ports == {
        "Gi1/0/1": {"Trunking VLANs Enabled": "1-10,20,30,", "Protected": "false"}
    }


def test_interfaces_switchport_ignores_fields_before_the_first_port() -> None:
    """A "Key: Value" line with no "Name:" line before it belongs to no port, so it is left out."""
    assert ParseShowInterfacesSwitchport("Switchport: Enabled\n").ports == {}


def test_interfaces_switchport_lab_sample() -> None:
    """The real SW1 output: four ports, every field read, and "Capture Mode Disabled" (no ": ") skipped.
    Et0/1 and Et0/3 are dynamic auto, operating as access ports (auto on both ends never forms a trunk)."""
    output = (SAMPLES / "show_interfaces_switchport_iol_l2.txt").read_text(encoding="utf-8")
    ports = ParseShowInterfacesSwitchport(output).ports
    assert list(ports) == ["Et0/0", "Et0/1", "Et0/2", "Et0/3"]
    assert ports["Et0/0"]["Administrative Mode"] == "static access"
    assert ports["Et0/0"]["Negotiation of Trunking"] == "Off"
    assert ports["Et0/0"]["Access Mode VLAN"] == "99 (MGMT)"
    assert ports["Et0/1"]["Administrative Mode"] == "dynamic auto"
    assert ports["Et0/1"]["Operational Mode"] == "static access"
    assert ports["Et0/1"]["Negotiation of Trunking"] == "On"
    assert ports["Et0/3"]["Appliance trust"] == "none"  # the last line of the last port
    assert "Capture Mode Disabled" not in ports["Et0/0"]
    assert len(ports["Et0/0"]) == 24  # the block has 25 lines with ": ", one of them the Name line


def test_empty_cdp_neighbors_detail_output() -> None:
    """No neighbors (or nothing printed) is an empty list, never None, and CDP counts as on."""
    facts = ParseShowCdpNeighborsDetail("")
    assert facts.links == []
    assert facts.cdp_enabled is True


def test_cdp_neighbors_detail_with_cdp_off() -> None:
    """With CDP off there are no links, and cdp_enabled says why."""
    facts = ParseShowCdpNeighborsDetail("% CDP is not enabled\n")
    assert facts.links == []
    assert facts.cdp_enabled is False


def test_cdp_neighbors_detail_reads_every_link_of_the_lab_switch() -> None:
    """The IOL sample: Switch2 on two of our ports is two links, then a router."""
    output = (SAMPLES / "show_cdp_neighbors_detail_iol_l2.txt").read_text(encoding="utf-8")
    facts = ParseShowCdpNeighborsDetail(output)
    assert facts.cdp_enabled is True
    assert facts.links == [
        CdpLink(
            local_interface="Ethernet0/0",
            remote_device_id="Switch2.example.com",
            remote_ip_address="192.0.2.12",
            remote_platform="Linux Unix",
            remote_capabilities=["Router", "Switch", "IGMP"],
            remote_interface="Ethernet0/0",
            remote_native_vlan=99,
            remote_duplex="full",
            remote_vtp_domain="",
            remote_version="17.18.2",
        ),
        CdpLink(
            local_interface="Ethernet0/1",
            remote_device_id="Switch2.example.com",
            remote_ip_address="192.0.2.12",
            remote_platform="Linux Unix",
            remote_capabilities=["Router", "Switch", "IGMP"],
            remote_interface="Ethernet0/1",
            remote_native_vlan=1,
            remote_duplex="full",
            remote_vtp_domain="",
            remote_version="17.18.2",
        ),
        CdpLink(
            local_interface="Ethernet0/2",
            remote_device_id="Router1.example.com",
            remote_ip_address="192.0.2.100",
            remote_platform="Linux Unix",
            remote_capabilities=["Router"],
            remote_interface="Ethernet0/1",
            remote_native_vlan=None,  # a router prints no Native VLAN line
            remote_duplex="full",
            remote_vtp_domain=None,  # ...and no VTP line: unknown, not ""
            remote_version="17.18.2",
        ),
    ]


def test_cdp_neighbors_detail_with_windows_line_endings() -> None:
    """A \\r before each line break doesn't end up in any value."""
    output = (SAMPLES / "show_cdp_neighbors_detail_iol_l2.txt").read_text(encoding="utf-8")
    unix = ParseShowCdpNeighborsDetail(output)
    windows = ParseShowCdpNeighborsDetail(output.replace("\n", "\r\n"))
    assert windows.links == unix.links


def test_cdp_neighbors_detail_ip_address_is_the_entry_address() -> None:
    """The management address can differ: the IP under "Entry address(es):" is the one kept."""
    output = (
        "-------------------------\n"
        "Device ID: Switch2\n"
        "Entry address(es): \n"
        "  IP address: 192.0.2.12\n"
        "Management address(es): \n"
        "  IP address: 192.0.2.99\n"
    )
    assert ParseShowCdpNeighborsDetail(output).links[0].remote_ip_address == "192.0.2.12"


def test_cdp_neighbors_detail_phone_in_ciscos_format() -> None:
    """An IP phone (Cisco's documented format, not from the lab): a port ID with a space, no IOS version."""
    output = (
        "-------------------------\n"
        "Device ID: SEP001122334455\n"
        "Entry address(es): \n"
        "  IP address: 192.0.2.50\n"
        "Platform: Cisco IP Phone 8851,  Capabilities: Host Phone Two-port Mac Relay \n"
        "Interface: GigabitEthernet1/0/5,  Port ID (outgoing port): Port 1\n"
        "Holdtime : 170 sec\n"
        "\n"
        "Version :\n"
        "sip88xx.12-8-1-0001-455\n"
        "\n"
        "advertisement version: 2\n"
        "Duplex: full\n"
    )
    link = ParseShowCdpNeighborsDetail(output).links[0]
    assert link.remote_platform == "Cisco IP Phone 8851"
    assert "Phone" in link.remote_capabilities
    assert link.local_interface == "GigabitEthernet1/0/5"
    assert link.remote_interface == "Port 1"
    assert link.remote_version is None
    assert link.remote_native_vlan is None


def test_cdp_neighbors_detail_entry_without_fields_gives_none() -> None:
    """An entry with only a Device ID line: every other field is None, capabilities []."""
    link = ParseShowCdpNeighborsDetail("-------------------------\nDevice ID: Switch2\n").links[0]
    assert link.remote_device_id == "Switch2"
    assert link.local_interface is None
    assert link.remote_ip_address is None
    assert link.remote_capabilities == []
    assert link.remote_vtp_domain is None


# Cisco's form for what the IOL sample doesn't show: a port that's down, err-disabled and shut down,
# a description, half duplex with collisions, Catalyst's "link type" part, lower reliability.
INTERFACES_BLOCKS = (
    "GigabitEthernet1/0/2 is down, line protocol is down (notconnect) \n"
    "  Description: Printer floor 2\n"
    "  MTU 1500 bytes, BW 10000 Kbit/sec, DLY 1000 usec, \n"
    "     reliability 200/255, txload 1/255, rxload 1/255\n"
    "  Auto-duplex, Auto-speed, media type is 10/100/1000BaseTX\n"
    "GigabitEthernet1/0/3 is down, line protocol is down (err-disabled) \n"
    "  Half-duplex, 100Mb/s, link type is auto, media type is 10/100/1000BaseTX\n"
    "     0 output errors, 12 collisions, 3 interface resets\n"
    "     0 babbles, 7 late collision, 0 deferred\n"
    "GigabitEthernet1/0/4 is administratively down, line protocol is down (disabled) \n"
)


def test_empty_interfaces_output() -> None:
    """No interfaces."""
    assert ParseShowInterfaces("").interfaces == {}


def test_interfaces_reads_every_interface_of_the_lab_switch() -> None:
    """The IOL sample: four switch ports and the management SVI."""
    output = (SAMPLES / "show_interfaces_iol_l2.txt").read_text(encoding="utf-8")
    interfaces = ParseShowInterfaces(output).interfaces
    assert list(interfaces) == ["Ethernet0/0", "Ethernet0/1", "Ethernet0/2", "Ethernet0/3", "Vlan99"]
    port = interfaces["Ethernet0/1"]
    assert (port.status, port.protocol, port.port_state) == ("up", "up", "connected")
    assert (port.duplex, port.speed, port.media_type) == ("Full", "Auto-speed", "10/100/1000BaseTX")
    assert (port.mtu, port.bandwidth_kbit, port.reliability) == (1500, 10000, 255)
    assert port.description is None
    assert port.ip_address is None
    assert port.counters["interface_resets"] == 1
    assert port.counters["late_collisions"] == 0


def test_interfaces_svi_has_an_address_and_no_port_fields() -> None:
    """An SVI has an IP address, but no port state, no duplex line and no collision counters."""
    output = (SAMPLES / "show_interfaces_iol_l2.txt").read_text(encoding="utf-8")
    svi = ParseShowInterfaces(output).interfaces["Vlan99"]
    assert svi.ip_address == "192.0.2.11/24"
    assert svi.port_state is None
    assert svi.duplex is None
    assert "collisions" not in svi.counters
    assert svi.counters["input_errors"] == 0


def test_interfaces_reads_ports_that_are_down() -> None:
    """notconnect, err-disabled and administratively down, each with its state in brackets."""
    interfaces = ParseShowInterfaces(INTERFACES_BLOCKS).interfaces
    assert interfaces["GigabitEthernet1/0/2"].port_state == "notconnect"
    assert interfaces["GigabitEthernet1/0/3"].port_state == "err-disabled"
    shut = interfaces["GigabitEthernet1/0/4"]
    assert (shut.status, shut.protocol, shut.port_state) == ("administratively down", "down", "disabled")


def test_interfaces_reads_description_reliability_duplex_and_counters() -> None:
    """A description, lower reliability, auto and half duplex, Catalyst's link type part, non-zero counters."""
    interfaces = ParseShowInterfaces(INTERFACES_BLOCKS).interfaces
    assert interfaces["GigabitEthernet1/0/2"].description == "Printer floor 2"
    assert interfaces["GigabitEthernet1/0/2"].reliability == 200
    assert interfaces["GigabitEthernet1/0/2"].duplex == "Auto"
    half = interfaces["GigabitEthernet1/0/3"]
    assert (half.duplex, half.speed, half.media_type) == ("Half", "100Mb/s", "10/100/1000BaseTX")
    assert half.counters == {"output_errors": 0, "collisions": 12, "late_collisions": 7, "interface_resets": 3}


def test_interfaces_with_lines_missing_gives_none() -> None:
    """An interface with only its first line: every other field is None, no counters."""
    shut = ParseShowInterfaces(INTERFACES_BLOCKS).interfaces["GigabitEthernet1/0/4"]
    assert shut.description is None
    assert shut.mtu is None
    assert shut.reliability is None
    assert shut.duplex is None
    assert shut.media_type is None
    assert shut.counters == {}


def test_interfaces_with_windows_line_endings() -> None:
    """\\r\\n line endings give the same interfaces."""
    windows = INTERFACES_BLOCKS.replace("\n", "\r\n")
    assert ParseShowInterfaces(windows).interfaces == ParseShowInterfaces(INTERFACES_BLOCKS).interfaces


# Cisco's form for what the IOL sample doesn't show: a port list continued on the next line, a VLAN
# without ports, other states, a type table with an MTU and a row for a VLAN the first table doesn't
# list, and a private VLAN table with rows that must not be read as VLANs.
VLAN_TABLES = (
    "\n"
    "VLAN Name                             Status    Ports\n"
    "---- -------------------------------- --------- -------------------------------\n"
    "1    default                          active    Gi1/0/1, Gi1/0/2, Gi1/0/3, Gi1/0/4\n"
    "                                                Gi1/0/5, Gi1/0/6\n"
    "10   Sales_Floor_2                    active    \n"
    "20   Old                              suspended Gi1/0/7\n"
    "30   Shut                             act/lshut \n"
    "\n"
    "VLAN Type  SAID       MTU   Parent RingNo BridgeNo Stp  BrdgMode Trans1 Trans2\n"
    "---- ----- ---------- ----- ------ ------ -------- ---- -------- ------ ------\n"
    "10   enet  100010     9000  -      -      -        -    -        0      0   \n"
    "40   enet  100040     1500  -      -      -        -    -        0      0   \n"
    "\n"
    "Primary Secondary Type              Ports\n"
    "------- --------- ----------------- ------------------------------------------\n"
    "100     101       isolated          Gi1/0/8\n"
)


def test_empty_vlan_output() -> None:
    """No table, no VLANs."""
    assert ParseShowVlan("").vlans == {}


def test_vlan_reads_every_vlan_of_the_lab_switch() -> None:
    """The IOL sample: VLAN 1 and 99 with two access ports each, 50, 51, 60 and 1002-1005 without ports,
    every MTU 1500, VLANs 50, 51 and 60 are Remote SPAN, no private VLANs."""
    vlans = ParseShowVlan((SAMPLES / "show_vlan_iol_l2.txt").read_text(encoding="utf-8")).vlans
    assert list(vlans) == [1, 50, 51, 60, 99, 1002, 1003, 1004, 1005]
    assert vlans[1] == Vlan(
        vlan_id=1, name="default", status="active", ports=["Et0/1", "Et0/3"], mtu=1500, is_remote_span=False,
        is_private_vlan=False,
    )
    assert vlans[50] == Vlan(
        vlan_id=50, name="VLAN0050", status="active", ports=[], mtu=1500, is_remote_span=True,
        is_private_vlan=False,
    )
    assert vlans[51].is_remote_span is True
    assert vlans[60].is_remote_span is True
    assert vlans[99] == Vlan(
        vlan_id=99, name="MGMT", status="active", ports=["Et0/0", "Et0/2"], mtu=1500, is_remote_span=False,
        is_private_vlan=False,
    )
    assert vlans[1002] == Vlan(
        vlan_id=1002, name="fddi-default", status="act/unsup", ports=[], mtu=1500, is_remote_span=False,
        is_private_vlan=False,
    )


def test_vlan_reads_a_port_list_continued_on_the_next_line() -> None:
    """A line with an empty VLAN column adds its ports to the VLAN above."""
    vlans = ParseShowVlan(VLAN_TABLES).vlans
    assert vlans[1].ports == ["Gi1/0/1", "Gi1/0/2", "Gi1/0/3", "Gi1/0/4", "Gi1/0/5", "Gi1/0/6"]


def test_vlan_reads_other_states_and_empty_port_lists() -> None:
    """suspended and act/lshut, and a VLAN without access ports."""
    vlans = ParseShowVlan(VLAN_TABLES).vlans
    assert vlans[10].ports == []
    assert vlans[20].status == "suspended"
    assert vlans[20].ports == ["Gi1/0/7"]
    assert vlans[30].status == "act/lshut"


def test_vlan_doesnt_read_private_vlans_as_vlans() -> None:
    """The private VLAN table also has 4 columns, but its rows aren't VLANs."""
    assert list(ParseShowVlan(VLAN_TABLES).vlans) == [1, 10, 20, 30]


def test_vlan_reads_the_mtu_from_the_second_table() -> None:
    """A VLAN's MTU comes from its row in the type table."""
    assert ParseShowVlan(VLAN_TABLES).vlans[10].mtu == 9000


def test_vlan_without_a_type_table_row_has_no_mtu() -> None:
    """A VLAN without a row in the type table (cut-off output) has mtu None, not a guessed 1500."""
    vlans = ParseShowVlan(VLAN_TABLES).vlans
    assert vlans[1].mtu is None
    assert vlans[20].mtu is None


def test_vlan_with_an_error_finds_nothing() -> None:
    """Without a dash line there are no column positions, so nothing is read as a VLAN."""
    assert ParseShowVlan("% Invalid input detected at '^' marker.\n").vlans == {}


def test_vlan_with_windows_line_endings() -> None:
    """\\r\\n line endings give the same VLANs."""
    windows = VLAN_TABLES.replace("\n", "\r\n")
    assert ParseShowVlan(windows).vlans == ParseShowVlan(VLAN_TABLES).vlans


# One VLAN table for the Remote SPAN tests: each test adds its own Remote SPAN section after it
RSPAN_VLAN_TABLE = (
    "VLAN Name                             Status    Ports\n"
    "---- -------------------------------- --------- -------------------------------\n"
    "50   VLAN0050                         active    \n"
    "60   VLAN0060                         active    \n"
    "70   VLAN0070                         active    \n"
    "99   MGMT                             active    Et0/0\n"
    "\n"
)


def test_vlan_without_a_remote_span_section_is_unknown() -> None:
    """Output cut off before the Remote SPAN section: is_remote_span stays None, not False."""
    assert ParseShowVlan(VLAN_TABLES).vlans[10].is_remote_span is None


def test_vlan_with_an_empty_remote_span_section() -> None:
    """The section is there but lists nothing (SW1 before RSPAN was configured): every VLAN is False."""
    output = RSPAN_VLAN_TABLE + (
        "Remote SPAN VLANs\n"
        "------------------------------------------------------------------------------\n"
        "\n"
        "Primary Secondary Type              Ports\n"
    )
    for vlan in ParseShowVlan(output).vlans.values():
        assert vlan.is_remote_span is False


def test_vlan_reads_remote_span_with_spaces_ranges_and_a_continued_line() -> None:
    """Another platform may print "50, 60" or continue a long list on the next line."""
    output = RSPAN_VLAN_TABLE + (
        "Remote SPAN VLANs\n"
        "------------------------------------------------------------------------------\n"
        "50, 60-61,\n"
        "70\n"
        "\n"
        "Primary Secondary Type              Ports\n"
    )
    vlans = ParseShowVlan(output).vlans
    assert vlans[50].is_remote_span is True
    assert vlans[60].is_remote_span is True
    assert vlans[70].is_remote_span is True
    assert vlans[99].is_remote_span is False
    assert 61 not in vlans  # listed in the range, but not in the VLAN table: not added


def test_vlan_remote_span_rows_end_at_the_private_vlan_header() -> None:
    """A number in the private VLAN table doesn't mark a VLAN as Remote SPAN."""
    output = RSPAN_VLAN_TABLE + (
        "Remote SPAN VLANs\n"
        "------------------------------------------------------------------------------\n"
        "50\n"
        "\n"
        "Primary Secondary Type              Ports\n"
        "------- --------- ----------------- ------------------------------------------\n"
        "60\n"
    )
    vlans = ParseShowVlan(output).vlans
    assert vlans[50].is_remote_span is True
    assert vlans[60].is_remote_span is False


def test_vlan_reads_private_vlans_of_the_lab_switch() -> None:
    """SW1 with private VLANs: 100 primary with isolated 101 (Et0/3) and community 102, community 103
    without a primary, primary 110 without secondaries."""
    vlans = ParseShowVlan((SAMPLES / "show_vlan_private_vlans_iol_l2.txt").read_text(encoding="utf-8")).vlans
    assert (vlans[100].private_vlan_type, vlans[100].primary_vlan) == ("primary", None)
    assert vlans[101] == Vlan(
        vlan_id=101, name="VLAN0101", status="active", ports=[], mtu=1500, is_remote_span=False,
        is_private_vlan=True, private_vlan_type="isolated", primary_vlan=100, private_vlan_ports=["Et0/3"],
    )
    assert (vlans[102].private_vlan_type, vlans[102].primary_vlan) == ("community", 100)
    assert (vlans[103].private_vlan_type, vlans[103].primary_vlan) == ("community", None)
    assert vlans[110].private_vlan_type == "primary"
    assert vlans[1].is_private_vlan is False
    assert vlans[1].ports == ["Et0/1"]  # Et0/3 is a private VLAN host port now, listed only in VLAN 101


def test_vlan_without_a_private_vlan_section_is_unknown() -> None:
    """Output cut off before the Primary Secondary section: is_private_vlan stays None, not False."""
    assert ParseShowVlan(RSPAN_VLAN_TABLE).vlans[50].is_private_vlan is None


def test_vlan_reads_a_non_operational_pair_and_a_continued_port_list() -> None:
    """Cisco's format, not verified on a device: the non-operational type, a port list on two lines."""
    output = RSPAN_VLAN_TABLE + (
        "Primary Secondary Type              Ports\n"
        "------- --------- ----------------- ------------------------------------------\n"
        "50      60        non-operational   Gi1/0/1, Gi1/0/2,\n"
        "                                    Gi1/0/3\n"
    )
    vlans = ParseShowVlan(output).vlans
    assert vlans[60].private_vlan_type == "non-operational"
    assert vlans[60].private_vlan_ports == ["Gi1/0/1", "Gi1/0/2", "Gi1/0/3"]
    assert vlans[99].is_private_vlan is False


# Cisco's form for what SW1 and SW2 don't show (not verified on a device): pvst ("ieee"), changed timers
# from the root, an edge port, a blocked port, and a port shut down by root guard ("BKN*" touching the cost).
STP_NON_ROOT = (
    "VLAN0010\n"
    "  Spanning tree enabled protocol ieee\n"
    "  Root ID    Priority    24586\n"
    "             Address     0000.0000.0200\n"
    "             Cost        100\n"
    "             Port        2 (Ethernet0/1)\n"
    "             Hello Time   1 sec  Max Age 10 sec  Forward Delay  7 sec\n"
    "\n"
    "  Bridge ID  Priority    32778  (priority 32768 sys-id-ext 10)\n"
    "             Address     0000.0000.0100\n"
    "             Hello Time   2 sec  Max Age 20 sec  Forward Delay 15 sec\n"
    "             Aging Time  300 sec\n"
    "\n"
    "Interface           Role Sts Cost      Prio.Nbr Type\n"
    "------------------- ---- --- --------- -------- --------------------------------\n"
    "Et0/1               Root FWD 100       128.2    P2p \n"
    "Gi1/0/5             Desg FWD 4         128.5    P2p Edge \n"
    "Gi1/0/6             Altn BLK 4         128.6    P2p \n"
    "Gi1/0/7             Desg BKN*4         128.7    P2p *ROOT_Inc \n"
)


def test_empty_spanning_tree_output() -> None:
    """No VLANs."""
    assert ParseShowSpanningTree("").vlans == {}


def test_spanning_tree_reads_every_vlan_of_the_lab_switch() -> None:
    """The IOL sample: SW1 is root of VLAN 1, 99 and 100, every value at its default."""
    output = (SAMPLES / "show_spanning_tree_iol_l2.txt").read_text(encoding="utf-8")
    vlans = ParseShowSpanningTree(output).vlans
    assert list(vlans) == [1, 99, 100]
    vlan = vlans[1]
    assert vlan.protocol == "rstp"
    assert vlan.is_root is True
    assert (vlan.root_priority, vlan.root_address) == (32769, "0000.0000.0100")
    assert (vlan.root_cost, vlan.root_port) == (None, None)
    assert (vlan.root_hello_time, vlan.root_max_age, vlan.root_forward_delay) == (2, 20, 15)
    assert (vlan.bridge_priority, vlan.bridge_address) == (32769, "0000.0000.0100")
    assert (vlan.bridge_hello_time, vlan.bridge_max_age, vlan.bridge_forward_delay) == (2, 20, 15)
    assert vlan.bridge_aging_time == 300
    assert vlan.ports == {
        "Et0/1": StpPort(
            interface="Et0/1", role="Desg", state="FWD", cost=100, port_priority=128, port_number=2,
            link_type="P2p",
        ),
    }
    assert vlans[99].bridge_priority == 32867  # 32768 + VLAN 99
    assert list(vlans[99].ports) == ["Et0/0", "Et0/2"]


def test_spanning_tree_private_vlan_host_port_is_in_its_primary_vlan() -> None:
    """Et0/3 is a host port in isolated VLAN 101: spanning tree runs for it in primary VLAN 100."""
    output = (SAMPLES / "show_spanning_tree_iol_l2.txt").read_text(encoding="utf-8")
    vlans = ParseShowSpanningTree(output).vlans
    assert list(vlans[100].ports) == ["Et0/3"]
    assert 101 not in vlans


def test_spanning_tree_reads_a_non_root_switch() -> None:
    """SW2 isn't root: the root's values (SW1), SW2's cost and port towards it, its own values."""
    output = (SAMPLES / "show_spanning_tree_nonroot_iol_l2.txt").read_text(encoding="utf-8")
    vlans = ParseShowSpanningTree(output).vlans
    assert list(vlans) == [1, 99]
    vlan = vlans[1]
    assert vlan.is_root is False
    assert (vlan.root_priority, vlan.root_address) == (32769, "0000.0000.0100")
    assert (vlan.root_cost, vlan.root_port) == (100, "Ethernet0/1")
    assert (vlan.bridge_priority, vlan.bridge_address) == (32769, "0000.0000.0200")
    assert (vlan.ports["Et0/1"].role, vlan.ports["Et0/1"].state) == ("Root", "FWD")
    assert vlans[99].root_port == "Ethernet0/0"


def test_spanning_tree_reads_pvst_and_the_root_timers_in_use() -> None:
    """pvst is "ieee". The root's changed timers are read from the root part, ours from the bridge part."""
    vlan = ParseShowSpanningTree(STP_NON_ROOT).vlans[10]
    assert vlan.protocol == "ieee"
    assert (vlan.root_priority, vlan.root_address) == (24586, "0000.0000.0200")
    assert (vlan.root_hello_time, vlan.root_max_age, vlan.root_forward_delay) == (1, 10, 7)
    assert (vlan.bridge_hello_time, vlan.bridge_max_age, vlan.bridge_forward_delay) == (2, 20, 15)


def test_spanning_tree_reads_port_roles_states_and_types() -> None:
    """An edge port, a blocked port, and a broken port whose "BKN*" touches the cost."""
    ports = ParseShowSpanningTree(STP_NON_ROOT).vlans[10].ports
    assert ports["Gi1/0/5"].link_type == "P2p Edge"
    assert (ports["Gi1/0/6"].role, ports["Gi1/0/6"].state) == ("Altn", "BLK")
    broken = ports["Gi1/0/7"]
    assert (broken.state, broken.cost, broken.link_type) == ("BKN", 4, "P2p *ROOT_Inc")


def test_spanning_tree_with_lines_missing_gives_none() -> None:
    """A VLAN line alone: every value None, not root, no ports."""
    vlan = ParseShowSpanningTree("VLAN0020\n").vlans[20]
    assert vlan.protocol is None
    assert vlan.is_root is False
    assert vlan.root_priority is None
    assert vlan.bridge_priority is None
    assert vlan.root_hello_time is None
    assert vlan.bridge_aging_time is None
    assert vlan.ports == {}


def test_spanning_tree_skips_mst_instances() -> None:
    """MST isn't parsed yet: its "MST0" blocks aren't VLANs, so nothing is read."""
    assert ParseShowSpanningTree("MST0\n  Spanning tree enabled protocol mstp\n").vlans == {}


def test_spanning_tree_with_windows_line_endings() -> None:
    """\\r\\n line endings give the same VLANs."""
    windows = STP_NON_ROOT.replace("\n", "\r\n")
    assert ParseShowSpanningTree(windows).vlans == ParseShowSpanningTree(STP_NON_ROOT).vlans


def test_empty_vtp_status_output() -> None:
    """Nothing printed: every value None."""
    facts = ParseShowVtpStatus("")
    assert facts.version_capable is None
    assert facts.version is None
    assert facts.domain is None
    assert facts.pruning_enabled is None
    assert facts.traps_enabled is None
    assert facts.last_modified_by is None
    assert facts.last_modified_at is None
    assert facts.mode is None
    assert facts.revision is None


def test_vtp_status_of_a_transparent_switch() -> None:
    """SW1 in transparent mode: revision 0, no domain, last changed locally."""
    facts = ParseShowVtpStatus((SAMPLES / "show_vtp_status_iol_l2.txt").read_text(encoding="utf-8"))
    assert facts.version_capable == "1 to 3"
    assert facts.version == 1
    assert facts.domain == ""
    assert facts.pruning_enabled is False
    assert facts.traps_enabled is False
    assert (facts.last_modified_by, facts.last_modified_at) == ("192.0.2.11", "12-7-26 12:42:51")
    assert facts.mode == "Transparent"
    assert facts.revision == 0


def test_vtp_status_of_a_server_switch() -> None:
    """SW2 in server mode with an empty domain: the case VTP rules look for."""
    facts = ParseShowVtpStatus((SAMPLES / "show_vtp_status_server_iol_l2.txt").read_text(encoding="utf-8"))
    assert facts.mode == "Server"
    assert facts.domain == ""
    assert facts.revision == 1
    assert facts.last_modified_by == "0.0.0.0"  # nobody has changed the VLANs through VTP yet


def test_vtp_status_reads_a_domain_and_enabled_pruning() -> None:
    """Cisco's form, not verified on a device: a domain name, pruning and traps on."""
    output = (
        "VTP Domain Name                 : CORP\n"
        "VTP Pruning Mode                : Enabled\n"
        "VTP Traps Generation            : Enabled\n"
    )
    facts = ParseShowVtpStatus(output)
    assert facts.domain == "CORP"
    assert facts.pruning_enabled is True
    assert facts.traps_enabled is True


def test_vtp_status_reads_the_mode_only_from_the_vlan_feature() -> None:
    """A mode line outside the "Feature VLAN" block (version 3 has more blocks) isn't read as the mode."""
    output = (
        "Feature MST:\n"
        "VTP Operating Mode                : Client\n"
    )
    assert ParseShowVtpStatus(output).mode is None


def test_vtp_status_with_windows_line_endings() -> None:
    """\\r\\n line endings give the same facts."""
    output = (SAMPLES / "show_vtp_status_iol_l2.txt").read_text(encoding="utf-8")
    assert vars(ParseShowVtpStatus(output.replace("\n", "\r\n"))) == vars(ParseShowVtpStatus(output))


def test_show_privilege_reads_the_level_from_the_sample() -> None:
    """The sample: the netaudit user at level 15."""
    output = (SAMPLES / "show_privilege_iol_l2.txt").read_text(encoding="utf-8")
    assert ParseShowPrivilege(output).level == 15


def test_show_privilege_reads_a_low_level() -> None:
    """Level 1, a normal user: the running-config may then be incomplete."""
    assert ParseShowPrivilege("Current privilege level is 1\n").level == 1


def test_show_privilege_refused_command_gives_none() -> None:
    """At level 0 'show' is refused: no line, so no level (not 0: we don't know it)."""
    output = "show privilege\n     ^\n% Invalid input detected at '^' marker.\n"
    assert ParseShowPrivilege(output).level is None


def test_show_privilege_empty_output_gives_none() -> None:
    """No output at all: unknown."""
    assert ParseShowPrivilege("").level is None


def test_show_privilege_out_of_range_gives_none() -> None:
    """16 isn't a Cisco privilege level: treated as unknown, never stored."""
    assert ParseShowPrivilege("Current privilege level is 16\n").level is None


def test_show_privilege_with_windows_line_endings() -> None:
    """\r\n line endings give the same level."""
    assert ParseShowPrivilege("Current privilege level is 15\r\n").level == 15
