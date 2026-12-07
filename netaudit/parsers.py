"""Parsers: turn a show command's raw output into facts. Facts only: deciding what is a problem is for the rules.

Device output is untrusted. Each value is found with a simple regular expression, and a value that isn't
found is None, so rules must treat None as unknown, never as passed."""

import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from netaudit.host import is_valid_hostname


class ParseShowVersion:
    """The facts netaudit reads from 'show version'. None = not found in the output."""

    def __init__(self, output: str) -> None:
        """Read the facts from the raw output of 'show version'. Never raises: what isn't found is None."""
        # "Switch uptime is 56 minutes": the hostname, then the uptime to the end of the line
        uptime_line = re.search(r"^(\S+) uptime is (.+)$", output, re.MULTILINE)
        hostname = uptime_line.group(1) if uptime_line else None
        # Device text: only a valid Cisco hostname is kept
        self.hostname: str | None = hostname if is_valid_hostname(hostname) else None
        # The uptime as a length of time, so rules can compare it: "2 years, 3 weeks, 1 day, 4 hours, 5 minutes"
        # becomes timedelta(days=751, minutes=245). A year counts as 365 days, a week as 7.
        self.uptime: timedelta | None = None
        if uptime_line:
            days = 0
            minutes = 0
            # findall gives every (number, unit) pair, e.g. [("2", "year"), ("3", "week"), ...].
            # "year" also matches "years", as the pattern only needs the start of the word.
            for number, unit in re.findall(r"(\d+) (year|week|day|hour|minute)", uptime_line.group(2)):
                if unit == "year":
                    days += int(number) * 365
                elif unit == "week":
                    days += int(number) * 7
                elif unit == "day":
                    days += int(number)
                elif unit == "hour":
                    minutes += int(number) * 60
                else:  # minute
                    minutes += int(number)
            self.uptime = timedelta(days=days, minutes=minutes)

        # "Cisco IOS Software ..., Linux Software (X86_64BI_LINUX_L2-ADVENTERPRISEK9-M), Version 17.18.2, ..."
        # The image is the first (...) on that line, the version runs up to the next space or comma
        image = re.search(r"^Cisco IOS.*?\(([^)]+)\)", output, re.MULTILINE)
        self.image: str | None = image.group(1) if image else None  # e.g. "X86_64BI_LINUX_L2-ADVENTERPRISEK9-M"
        version = re.search(r"^Cisco IOS.*?, Version ([^\s,]+)", output, re.MULTILINE)
        self.version: str | None = version.group(1) if version else None  # e.g. "17.18.2"

        # "Configuration register is 0x0"
        config_register = re.search(r"^Configuration register is (\S+)", output, re.MULTILINE)
        # e.g. "0x2102" (normal), or "0x0" on IOL. A rule must look for 0x2142: the device ignores its startup
        # config at boot (password recovery). Dangerous on a production device: anyone with console access is in.
        self.config_register: str | None = config_register.group(1) if config_register else None
        # "Configuration register is 0x0 (will be 0x2142 at next reload)": someone changed it, and the new value
        # is used at the next boot. None when the line has no "will be" part (no change pending).
        next_register = re.search(
            r"^Configuration register is \S+ \(will be (\S+) at next reload\)", output, re.MULTILINE
        )
        self.next_config_register: str | None = next_register.group(1) if next_register else None

        # "Last reload reason: Unknown reason". Others are e.g. "Reload Command" and "power-on"
        reload_reason = re.search(r"^Last reload reason: (.+)$", output, re.MULTILINE)
        self.last_reload_reason: str | None = reload_reason.group(1).strip() if reload_reason else None

        # "Compiled Fri 19-Dec-25 03:28 by mcpre": the weekday is skipped, the date and time are read.
        # When the IOS image was compiled, to see how old the software is.
        compiled_line = re.search(r"^Compiled \S+ (\S+ \d\d:\d\d)", output, re.MULTILINE)
        self.compiled: datetime | None = None
        if compiled_line:
            try:
                # "19-Dec-25 03:28": %d day, %b month as Jan-Dec, %y year in two digits, %H:%M hours and minutes
                self.compiled = datetime.strptime(compiled_line.group(1), "%d-%b-%y %H:%M")
            except ValueError:  # strptime raises ValueError for text that doesn't fit the format
                pass  # stays None: unknown

        # "The password-recovery mechanism is enabled." on Catalyst switches, "disabled" after
        # no service password-recovery. IOL, routers and older images don't print it: then None (unknown).
        recovery_line = re.search(r"password-recovery mechanism is (enabled|disabled)", output, re.IGNORECASE)
        self.password_recovery: bool | None = None
        if recovery_line:
            self.password_recovery = recovery_line.group(1).lower() == "enabled"  # True or False


class ParseShowRunningConfig:
    """The structure of 'show running-config': every top-level line and the indented lines under it.

    Rules ask it what they need, e.g. "ip http server" in sections, or the lines of
    sections["interface Ethernet0/0"]. Known limit: the text of a banner isn't indented, so its lines would
    look like top-level lines."""

    def __init__(self, output: str) -> None:
        """Read the sections from the raw output of 'show running-config'. Never raises.

        sections maps each top-level line to its indented lines, stripped, in order: [] if it has none,
        e.g. {"hostname Switch": [], "interface Ethernet0/0": ["switchport mode access"]}."""
        self.sections : dict[str, list[str]] = {}  # top-level line -> the indented lines under it
        current_section : str | None = None  # the top-level line the next indented line belongs to
        for line in output.splitlines():
            if line.strip().startswith("!"):  # "!" lines are separators and comments, never config
                continue
            # Not config: empty lines, the header before the config, and the "end" line after it
            if len(line.strip()) == 0 or line.startswith("end") or line.startswith("Building configuration") or line.startswith("Current configuration"):
                continue
            elif line.startswith(" ") and current_section is not None:
                self.sections[current_section].append(line.strip())  # add to the current section
            else:
                current_section = line.strip()  # new section header
                self.sections[current_section] = []  # initialize the list for this section


class ParseShowInterfacesSwitchport:
    """The facts from 'show interfaces switchport': for every switch port, the "Key: Value" lines under its
    "Name:" line, e.g. its administrative mode, even when that is the default and not in the running-config.

    A router or a device without switch ports prints nothing for it, so ports is then {}. Lines without
    ": " are skipped: a long VLAN list continues on the next line, so such a value can be cut short."""

    def __init__(self, output: str) -> None:
        """Read every port block from the raw output of 'show interfaces switchport'. Never raises.

        ports maps each port name to its fields, keys and values as the device prints them, e.g.
        {"Et0/1": {"Switchport": "Enabled", "Administrative Mode": "dynamic desirable", ...}}."""
        self.ports: dict[str, dict[str, str]] = {}  # port name -> field name -> value
        current_port: str | None = None  # the port the next "Key: Value" line belongs to
        for line in output.splitlines():
            # "Administrative Mode: dynamic desirable" -> "Administrative Mode", ": ", "dynamic desirable"
            key, separator, value = line.strip().partition(": ")
            if separator == "":  # no ": " in the line: empty lines, the rest of a long VLAN list
                continue
            if key == "Name":  # "Name: Et0/1" starts the next port
                current_port = value
                self.ports[current_port] = {}
            elif current_port is not None:  # a field of the current port
                self.ports[current_port][key] = value


@dataclass
class CdpLink:
    """One neighbor link from 'show cdp neighbors detail': a device CDP sees on one of our ports.
    local_interface is our side of the link, every remote_ field is the neighbor's side.
    None = the entry doesn't print that field (a router has no native VLAN line, for example)."""
    local_interface: str | None  # our port, "Interface: Ethernet0/1"
    remote_device_id: str | None  # the neighbor's name as it sends it, "Device ID: Switch2.example.com"
    remote_ip_address: str | None  # the first "IP address:" under "Entry address(es):"
    remote_platform: str | None  # e.g. "cisco WS-C2960X-48TS-L", "Linux Unix" on IOL
    remote_capabilities: list[str]  # e.g. ["Router", "Switch", "IGMP"], [] if none are listed.
    # Known limit: Cisco's "Two-port Mac Relay" (IP phones) has spaces, so it comes out as three words.
    remote_interface: str | None  # the neighbor's port, "Port ID (outgoing port): Ethernet0/1"
    remote_native_vlan: int | None  # the neighbor's native VLAN on this link
    remote_duplex: str | None  # the neighbor's duplex on this link, e.g. "full"
    remote_vtp_domain: str | None  # "VTP Management Domain: 'CORP'" -> "CORP", '' -> "" (empty, but printed)
    remote_version: str | None  # the neighbor's IOS version, e.g. "17.18.2". None for non-IOS neighbors


class ParseShowCdpNeighborsDetail:
    """The facts from 'show cdp neighbors detail': every neighbor CDP sees, one entry per local port.
    The same device on two of our ports is two entries."""

    def __init__(self, output: str) -> None:
        """Read every neighbor entry from the raw output of 'show cdp neighbors detail'. Never raises.

        links is a list of CdpLink, [] if there are none. cdp_enabled is False when the device says CDP is
        off, so "CDP off" and "CDP on, no neighbors" (both no links) are different facts."""
        # With CDP off, the whole output is this one line (Cisco's format, not verified on a device yet)
        self.cdp_enabled: bool = "% CDP is not enabled" not in output
        self.links: list[CdpLink] = []
        # Each link is one entry between lines of dashes ("-------------------------"). Splitting first means
        # every search below only sees one link's lines, so a field can't be read from the next entry.
        for entry in re.split(r"^-+\s*$", output, flags=re.MULTILINE):
            # "Device ID: Switch2.example.com": the rest of the line, as the neighbor may send spaces in it
            device_id = re.search(r"^Device ID: (.+?)\s*$", entry, re.MULTILINE)
            if not device_id:  # not an entry: the text before the first dash line, or CDP is off
                continue
            # "Entry address(es): " then the next line "  IP address: 192.0.2.12". Anchored on the Entry line,
            # because "IP address:" also appears under "Management address(es):".
            ip_address = re.search(r"^Entry address\(es\):\s*\n\s+IP address: (\S+)", entry, re.MULTILINE)
            # "Platform: Linux Unix,  Capabilities: Router Switch IGMP ": two values on one line
            platform_line = re.search(r"^Platform: (.+?),\s+Capabilities: (.*)$", entry, re.MULTILINE)
            # "Interface: Ethernet0/1,  Port ID (outgoing port): Ethernet0/1": our port, then theirs
            interface_line = re.search(
                r"^Interface: (.+?),\s+Port ID \(outgoing port\): (.+?)\s*$", entry, re.MULTILINE
            )
            native_vlan = re.search(r"^Native VLAN: (\d+)", entry, re.MULTILINE)
            duplex = re.search(r"^Duplex: (\S+)", entry, re.MULTILINE)
            vtp_domain = re.search(r"^VTP Management Domain: '(.*)'", entry, re.MULTILINE)
            # The same regex as ParseShowVersion's version, so ours and theirs are read the same way
            version = re.search(r"^Cisco IOS.*?, Version ([^\s,]+)", entry, re.MULTILINE)

            # .split() with no argument splits on any run of spaces and drops the trailing one
            capabilities = platform_line.group(2).split() if platform_line else []
            self.links.append(
                CdpLink(
                    local_interface=interface_line.group(1) if interface_line else None,
                    remote_device_id=device_id.group(1),
                    remote_ip_address=ip_address.group(1) if ip_address else None,
                    remote_platform=platform_line.group(1) if platform_line else None,
                    remote_capabilities=capabilities,
                    remote_interface=interface_line.group(2) if interface_line else None,
                    remote_native_vlan=int(native_vlan.group(1)) if native_vlan else None,
                    remote_duplex=duplex.group(1) if duplex else None,
                    remote_vtp_domain=vtp_domain.group(1) if vtp_domain else None,
                    remote_version=version.group(1) if version else None,
                )
            )


# The counters ParseShowInterfaces reads: our name -> regex, group 1 is the number. A counter the device
# doesn't print for an interface (an SVI has no collisions) is left out of its counters, never 0.
SHOW_INTERFACES_COUNTERS = {
    "input_errors": r"(\d+) input errors",
    "crc": r"(\d+) CRC",
    "frame": r"(\d+) frame",
    "runts": r"(\d+) runts",
    "giants": r"(\d+) giants",
    "input_drops": r"Input queue: \d+/\d+/(\d+)/",  # size/max/drops/flushes: the third number
    "output_errors": r"(\d+) output errors",
    "collisions": r"(\d+) collisions",
    "late_collisions": r"(\d+) late collision",  # Cisco prints it singular: "0 late collision"
    "interface_resets": r"(\d+) interface resets",
    "output_drops": r"Total output drops: (\d+)",
}


@dataclass
class Interface:
    """One interface from 'show interfaces'. None = the device doesn't print that line for it
    (an SVI has no duplex line, a switch port no IP address)."""
    name: str  # as printed, the long name: "Ethernet0/1", "GigabitEthernet1/0/2", "Vlan99"
    status: str  # "up", "down" or "administratively down" (the line, layer 1)
    protocol: str  # "up" or "down" (line protocol, layer 2)
    port_state: str | None  # in brackets on switch ports: "connected", "notconnect", "err-disabled", ...
    description: str | None
    ip_address: str | None  # "192.0.2.11/24"
    mtu: int | None
    bandwidth_kbit: int | None  # BW, what routing protocols and QoS calculate with, not the link speed
    reliability: int | None  # "reliability 255/255": out of 255, 255 = no errors lately (5-minute average)
    duplex: str | None  # "Full", "Half" or "Auto" (not negotiated yet)
    speed: str | None  # "1000Mb/s", "Auto-speed"
    media_type: str | None  # "10/100/1000BaseTX"
    counters: dict[str, int] = field(default_factory=dict)  # SHOW_INTERFACES_COUNTERS name -> number


class ParseShowInterfaces:
    """The facts from 'show interfaces': every interface's state, settings and error counters.
    Not parsed: MAC address and hardware, DLY, load, encapsulation, keepalive, flow control, ARP,
    last input/output, rates, packet and byte counts, broadcasts, babbles, deferred, carrier, buffers."""

    def __init__(self, output: str) -> None:
        """Read every interface from the raw output of 'show interfaces'. Never raises.

        interfaces maps each name to its Interface, {} if there are none."""
        self.interfaces: dict[str, Interface] = {}
        # Every interface starts with a line that isn't indented ("Ethernet0/1 is up, ..."), and the rest
        # of its lines are. Splitting before every such line gives one block per interface, so a value
        # can't be read from the next one. (?=\S) matches the place before a non-space, without taking it.
        for block in re.split(r"^(?=\S)", output, flags=re.MULTILINE):
            # "Ethernet0/1 is up, line protocol is up (connected)": name, status, protocol, port state.
            # (?: ... )? is an optional group that isn't numbered: an SVI has no state in brackets.
            first_line = re.match(r"(\S+) is (.+?), line protocol is (\S+)(?:.*\((\S+)\))?", block)
            if not first_line:  # not an interface: empty text before the first one
                continue
            description = re.search(r"^\s+Description: (.+?)\s*$", block, re.MULTILINE)
            ip_address = re.search(r"^\s+Internet address is (\S+)", block, re.MULTILINE)
            mtu_line = re.search(r"^\s+MTU (\d+) bytes, BW (\d+) Kbit", block, re.MULTILINE)
            reliability = re.search(r"^\s+reliability (\d+)/255", block, re.MULTILINE)
            # "Full-duplex, Auto-speed, media type is 10/100/1000BaseTX", on Catalyst with
            # ", link type is auto" before the media type: .*? skips whatever is between
            duplex_line = re.search(
                r"^\s+(\S+)-duplex, ([^,]+),.*?media type is (.+?)\s*$", block, re.MULTILINE
            )
            interface = Interface(
                name=first_line.group(1),
                status=first_line.group(2),
                protocol=first_line.group(3),
                port_state=first_line.group(4),  # None when the optional group didn't match
                description=description.group(1) if description else None,
                ip_address=ip_address.group(1) if ip_address else None,
                mtu=int(mtu_line.group(1)) if mtu_line else None,
                bandwidth_kbit=int(mtu_line.group(2)) if mtu_line else None,
                reliability=int(reliability.group(1)) if reliability else None,
                duplex=duplex_line.group(1) if duplex_line else None,
                speed=duplex_line.group(2) if duplex_line else None,
                media_type=duplex_line.group(3) if duplex_line else None,
            )
            for counter, pattern in SHOW_INTERFACES_COUNTERS.items():
                found = re.search(pattern, block)
                if found:
                    interface.counters[counter] = int(found.group(1))
            self.interfaces[interface.name] = interface


@dataclass
class Vlan:
    """One VLAN from 'show vlan'."""
    vlan_id: int
    name: str  # IOS cuts it to fit the column
    status: str  # "active", "suspended", "act/unsup" (1002-1005), "act/lshut" (shutdown), ...
    ports: list[str] = field(default_factory=list)  # access ports in this VLAN, short names: ["Et0/1"].
    # Trunk ports are never listed here, so [] doesn't mean the VLAN is unused.
    mtu: int | None = None  # from the second table. None = its row wasn't there (cut-off output)
    # True = a Remote SPAN VLAN: it carries a copy of traffic to another switch. None = the Remote SPAN
    # section wasn't in the output (cut-off), so unknown: never read None as "not mirrored".
    is_remote_span: bool | None = None
    # Private VLANs, from the Primary Secondary table. None = that section wasn't in the output (unknown).
    is_private_vlan: bool | None = None  # False = the section is there and this VLAN isn't in it
    private_vlan_type: str | None = None  # "primary", "isolated", "community", "non-operational"
    primary_vlan: int | None = None  # a secondary's primary. None on a primary, or a secondary without one
    private_vlan_ports: list[str] = field(default_factory=list)  # ports in the pair's row, on the secondary.
    # A private VLAN host port is only listed here, never in ports (verified on SW1: Et0/3).


class ParseShowVlan:
    """The facts from 'show vlan': every VLAN with its name, status, access ports and MTU, whether it is
    a Remote SPAN VLAN, and its private VLAN role.

    The output has several sections, each starting with a header line. The header says which section
    the following lines belong to, so a row is only read inside a section this parser knows.
    In the first table (VLAN, Name, Status, Ports) the dash line under the header gives where each
    column starts, so a column is cut out by position. In the second table every value is one word.
    The private VLAN table is cut by the positions of its own dash line.
    Not parsed: type, SAID, parent, ring, bridge, STP and translation columns (FDDI and Token Ring
    leftovers)."""

    def __init__(self, output: str) -> None:
        """Read every VLAN from the raw output of 'show vlan'. Never raises.

        vlans maps each VLAN number to its Vlan, {} if there is no table (an error, a router)."""
        self.vlans: dict[int, Vlan] = {}
        # "vlans", "types", "rspan", "private", or None (before the first header)
        section: str | None = None
        vlan_column_starts: list[int] | None = None  # where VLAN, Name, Status and Ports start, from the dash line
        current_vlan: Vlan | None = None  # the VLAN a continued port list belongs to
        private_column_starts: list[int] | None = None  # Primary, Secondary, Type, Ports, from its dash line
        current_secondary: Vlan | None = None  # the secondary a continued private VLAN port list belongs to
        for line in output.splitlines():
            # A header line says which section the next lines belong to
            if line.startswith("VLAN Name"):
                section = "vlans"
                continue
            if line.startswith("VLAN Type"):
                section = "types"
                continue
            if line.startswith("Remote SPAN VLANs"):
                section = "rspan"
                # The section is there, so every VLAN not listed in it is known not to be Remote SPAN
                for vlan in self.vlans.values():
                    vlan.is_remote_span = False
                continue
            if line.startswith("Primary Secondary"):
                section = "private"
                # The section is there, so every VLAN not listed in it is known not to be a private VLAN
                for vlan in self.vlans.values():
                    vlan.is_private_vlan = False
                continue

            if section == "vlans":
                # "---- -------------------------------- --------- -----": runs of dashes split by spaces
                if re.fullmatch(r"-+( +-+)+\s*", line):
                    vlan_column_starts = []
                    for dashes in re.finditer(r"-+", line):  # every run of dashes, in order
                        vlan_column_starts.append(dashes.start())
                    continue
                # Before the dash line (or a table of another shape) there are no positions to cut at
                if vlan_column_starts is None or len(vlan_column_starts) != 4 or line.strip() == "":
                    continue
                vlan_text = line[:vlan_column_starts[1]].strip()
                if vlan_text == "":  # a long port list continued: the ports belong to the VLAN above
                    if current_vlan is None:
                        continue
                elif vlan_text.isdigit():  # a new VLAN
                    current_vlan = Vlan(
                        vlan_id=int(vlan_text),
                        name=line[vlan_column_starts[1]:vlan_column_starts[2]].strip(),
                        status=line[vlan_column_starts[2]:vlan_column_starts[3]].strip(),
                    )
                    self.vlans[current_vlan.vlan_id] = current_vlan
                else:  # not a VLAN row
                    current_vlan = None
                    continue
                # "Et0/1, Et0/3" -> ["Et0/1", "Et0/3"]. An empty Ports column adds nothing.
                for port in line[vlan_column_starts[3]:].split(","):
                    port = port.strip()
                    if port != "":
                        current_vlan.ports.append(port)

            elif section == "types":
                # "99   enet  100099     1500  - ...": the VLAN, then the MTU as the 4th word. The dash
                # line and empty (or spaces-only) lines don't start with a number, so they're skipped.
                parts = line.split()
                if len(parts) >= 4 and parts[0].isdigit() and parts[3].isdigit():
                    vlan_id = int(parts[0])
                    if vlan_id in self.vlans:  # a row for a VLAN the first table didn't list is skipped
                        self.vlans[vlan_id].mtu = int(parts[3])

            elif section == "rspan":
                # "50-51,60" (verified on SW1): VLANs and ranges split by commas, no spaces. Every line
                # until the next header is read, so a list continued on the next line is read too. The
                # dash line and empty lines have no numbers, so they mark nothing.
                for part in line.split(","):
                    part = part.strip()  # "60  " -> "60" (SW1 ends the line with spaces)
                    listed: list[int] = []  # the VLAN numbers this part stands for
                    if part.isdigit():  # one VLAN: "60"
                        listed.append(int(part))
                    elif re.fullmatch(r"\d+-\d+", part):  # a range: "50-51" = 50 and 51
                        first, last = part.split("-")
                        for vlan_id in range(int(first), int(last) + 1):
                            listed.append(vlan_id)
                    for vlan_id in listed:
                        if vlan_id in self.vlans:  # a VLAN the first table didn't list is skipped, as for MTU
                            self.vlans[vlan_id].is_remote_span = True

            elif section == "private":
                # "------- --------- ----------------- -----": the same kind of dash line as the first table
                if re.fullmatch(r"-+( +-+)+\s*", line):
                    private_column_starts = []
                    for dashes in re.finditer(r"-+", line):
                        private_column_starts.append(dashes.start())
                    continue
                if private_column_starts is None or len(private_column_starts) != 4 or line.strip() == "":
                    continue
                # A row ends early when its Type or Ports column is empty ("110     none      primary"):
                # slicing past the end of a string gives "", never an error
                primary_text = line[:private_column_starts[1]].strip()
                secondary_text = line[private_column_starts[1]:private_column_starts[2]].strip()
                type_text = line[private_column_starts[2]:private_column_starts[3]].strip()
                ports_text = line[private_column_starts[3]:]
                if primary_text == "" and secondary_text == "":
                    # A long port list continued (Cisco's format, not verified on a device)
                    if current_secondary is None:
                        continue
                else:
                    current_secondary = None
                    # "none" = that side isn't there: a secondary without a primary, or the other way round
                    if primary_text.isdigit() and int(primary_text) in self.vlans:
                        primary = self.vlans[int(primary_text)]
                        primary.is_private_vlan = True
                        primary.private_vlan_type = "primary"
                    if secondary_text.isdigit() and int(secondary_text) in self.vlans:
                        current_secondary = self.vlans[int(secondary_text)]
                        current_secondary.is_private_vlan = True
                        current_secondary.private_vlan_type = type_text
                        if primary_text.isdigit():
                            current_secondary.primary_vlan = int(primary_text)
                    if current_secondary is None:  # no secondary on this row: its ports have nowhere to go
                        continue
                # "Et0/3, Et0/4" -> ["Et0/3", "Et0/4"]
                for port in ports_text.split(","):
                    port = port.strip()
                    if port != "":
                        current_secondary.private_vlan_ports.append(port)
