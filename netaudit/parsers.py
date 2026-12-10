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
        e.g. {"hostname Switch": [], "interface Ethernet0/0": ["switchport mode access"]}.
        complete is True when the "end" line was seen, False when the output stopped before it (or isn't a
        config at all, e.g. a refusal by command authorization)."""
        self.sections : dict[str, list[str]] = {}  # top-level line -> the indented lines under it
        self.complete: bool = False  # True when the "end" line was seen: the device sent the whole config
        current_section : str | None = None  # the top-level line the next indented line belongs to
        for line in output.splitlines():
            if line.strip().startswith("!"):  # "!" lines are separators and comments, never config
                continue
            # Exactly "end": the device's own last line. Not startswith("end"): that would also drop a
            # top-level line that begins with "end"
            if line.strip() == "end":
                self.complete = True
                continue
            # Not config: empty lines and the header before the config
            if len(line.strip()) == 0 or line.startswith("Building configuration") or line.startswith("Current configuration"):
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


@dataclass
class StpPort:
    """One port's row in a VLAN's spanning tree, from 'show spanning-tree'."""
    interface: str  # short name, "Et0/1" (the same form as switchport and show vlan)
    role: str  # "Root", "Desg", "Altn", "Back", "Mstr", "Disb"
    state: str  # "FWD", "BLK", "LRN", "LIS", "DIS", "BKN" (broken: shut down by a guard)
    cost: int
    port_priority: int  # "128.2" -> 128
    port_number: int  # "128.2" -> 2
    link_type: str  # as printed: "P2p", "Shr", "P2p Edge" (portfast active), "P2p *ROOT_Inc", ...


@dataclass
class StpVlan:
    """One VLAN's spanning tree from 'show spanning-tree'. None = the line wasn't printed.
    root_ fields are about the root bridge (its timers are the ones in use, every switch takes them
    from the root), bridge_ fields about this switch (its timers only count if it becomes root)."""
    vlan_id: int
    protocol: str | None  # "rstp" (rapid-pvst), "ieee" (pvst)
    root_priority: int | None  # as printed, includes the VLAN: 32769 = 32768 + VLAN 1
    root_address: str | None  # the root bridge's MAC
    is_root: bool  # "This bridge is the root"
    root_cost: int | None  # our path cost to the root. None when we are the root
    root_port: str | None  # our port towards the root, long name: "Ethernet0/1". None when we are the root
    root_hello_time: int | None  # seconds, default 2
    root_max_age: int | None  # seconds, default 20
    root_forward_delay: int | None  # seconds, default 15
    bridge_priority: int | None  # as printed, the same unit as root_priority
    bridge_address: str | None  # our MAC
    bridge_hello_time: int | None
    bridge_max_age: int | None
    bridge_forward_delay: int | None
    bridge_aging_time: int | None  # seconds a learned MAC address is kept, default 300
    ports: dict[str, StpPort] = field(default_factory=dict)  # interface -> its row


class ParseShowSpanningTree:
    """The facts from 'show spanning-tree': for every VLAN, the root bridge, this switch's own values,
    and every port's role and state.

    A VLAN without active ports isn't printed, so a VLAN missing here doesn't mean spanning tree is off
    for it. Not parsed: MST ("MST0" blocks are skipped, so vlans is {} in MST mode)."""

    def __init__(self, output: str) -> None:
        """Read every VLAN from the raw output of 'show spanning-tree'. Never raises.

        vlans maps each VLAN number to its StpVlan, {} if there are none."""
        self.vlans: dict[int, StpVlan] = {}
        # Every VLAN starts with a line like "VLAN0001" (spaces may follow): split before each one, so a
        # value can't be read from the next VLAN
        for block in re.split(r"^(?=VLAN\d+\s*$)", output, flags=re.MULTILINE):
            vlan_line = re.match(r"VLAN(\d+)\s*$", block, re.MULTILINE)
            if not vlan_line:  # the text before the first VLAN
                continue
            # The root's lines come before "Bridge ID", ours after it, and both have Address and Hello
            # Time lines: splitting there makes each search only see its own part.
            # "".partition("x") gives ("", "", ""), so without a "Bridge ID" line bridge_part is "".
            root_part, _, bridge_part = block.partition("Bridge ID")
            protocol = re.search(r"^\s+Spanning tree enabled protocol (\S+)", root_part, re.MULTILINE)
            root_priority = re.search(r"^\s+Root ID\s+Priority\s+(\d+)", root_part, re.MULTILINE)
            root_address = re.search(r"^\s+Address\s+(\S+)", root_part, re.MULTILINE)
            root_cost = re.search(r"^\s+Cost\s+(\d+)", root_part, re.MULTILINE)
            root_port = re.search(r"^\s+Port\s+\d+ \((\S+)\)", root_part, re.MULTILINE)  # "Port 2 (Ethernet0/1)"
            # "Hello Time   2 sec  Max Age 20 sec  Forward Delay 15 sec": three timers on one line
            timers = r"^\s+Hello Time\s+(\d+) sec\s+Max Age\s+(\d+) sec\s+Forward Delay\s+(\d+) sec"
            root_timers = re.search(timers, root_part, re.MULTILINE)
            # bridge_part starts right after "Bridge ID": "  Priority    32769  (priority 32768 ..."
            bridge_priority = re.match(r"\s+Priority\s+(\d+)", bridge_part)
            bridge_address = re.search(r"^\s+Address\s+(\S+)", bridge_part, re.MULTILINE)
            bridge_timers = re.search(timers, bridge_part, re.MULTILINE)
            aging_time = re.search(r"^\s+Aging Time\s+(\d+)", bridge_part, re.MULTILINE)
            vlan = StpVlan(
                vlan_id=int(vlan_line.group(1)),
                protocol=protocol.group(1) if protocol else None,
                root_priority=int(root_priority.group(1)) if root_priority else None,
                root_address=root_address.group(1) if root_address else None,
                is_root="This bridge is the root" in root_part,
                root_cost=int(root_cost.group(1)) if root_cost else None,
                root_port=root_port.group(1) if root_port else None,
                root_hello_time=int(root_timers.group(1)) if root_timers else None,
                root_max_age=int(root_timers.group(2)) if root_timers else None,
                root_forward_delay=int(root_timers.group(3)) if root_timers else None,
                bridge_priority=int(bridge_priority.group(1)) if bridge_priority else None,
                bridge_address=bridge_address.group(1) if bridge_address else None,
                bridge_hello_time=int(bridge_timers.group(1)) if bridge_timers else None,
                bridge_max_age=int(bridge_timers.group(2)) if bridge_timers else None,
                bridge_forward_delay=int(bridge_timers.group(3)) if bridge_timers else None,
                bridge_aging_time=int(aging_time.group(1)) if aging_time else None,
            )
            # "Et0/1               Desg FWD 100       128.2    P2p ": interface, role, state, cost,
            # priority.number, type. "BKN*4" (a broken port) has a * and maybe no space before the cost.
            # The header row doesn't match: "Sts" isn't three capital letters.
            port_row = r"^(\S+)\s+(\S+)\s+([A-Z]{3})\*?\s*(\d+)\s+(\d+)\.(\d+)\s+(.*?)\s*$"
            for row in re.finditer(port_row, bridge_part, re.MULTILINE):
                vlan.ports[row.group(1)] = StpPort(
                    interface=row.group(1),
                    role=row.group(2),
                    state=row.group(3),
                    cost=int(row.group(4)),
                    port_priority=int(row.group(5)),
                    port_number=int(row.group(6)),
                    link_type=row.group(7),
                )
            self.vlans[vlan.vlan_id] = vlan


class ParseShowVtpStatus:
    """The facts from 'show vtp status': the switch's VTP mode, version, domain and revision.
    In server and client mode these are not in the running-config (VTP keeps them in vlan.dat).

    Only the "Feature VLAN" block's mode is read: VTP version 3 prints more Feature blocks (MST,
    UNKNOWN), each with its own mode (not verified on a device). Not parsed: device ID (a MAC), local
    updater, maximum and existing VLAN counts (show vlan has the VLANs), MD5 digest."""

    def __init__(self, output: str) -> None:
        """Read the facts from the raw output of 'show vtp status'. Never raises.
        Every value is None when its line isn't printed (an error, a device without VTP)."""
        # "VTP Version capable             : 1 to 3": the name, spaces, " : ", the value.
        # \s?(.*?)\s*$ allows an empty value: "VTP Domain Name                 : " -> ""
        version_capable = re.search(r"^VTP Version capable\s+:\s?(.*?)\s*$", output, re.MULTILINE)
        version = re.search(r"^VTP version running\s+:\s*(\d+)", output, re.MULTILINE)
        domain = re.search(r"^VTP Domain Name\s+:\s?(.*?)\s*$", output, re.MULTILINE)
        pruning = re.search(r"^VTP Pruning Mode\s+:\s*(\S+)", output, re.MULTILINE)
        traps = re.search(r"^VTP Traps Generation\s+:\s*(\S+)", output, re.MULTILINE)
        # "Configuration last modified by 192.0.2.11 at 12-7-26 12:42:51": who (0.0.0.0 = nobody yet) and when
        modified = re.search(r"^Configuration last modified by (\S+) at (.+?)\s*$", output, re.MULTILINE)
        # The mode and revision belong to the VLAN feature: only search after "Feature VLAN:", so a later
        # Feature block (version 3) can't be read instead
        _, _, feature_vlan = output.partition("Feature VLAN:")
        mode = re.search(r"^VTP Operating Mode\s+:\s*(.*?)\s*$", feature_vlan, re.MULTILINE)
        revision = re.search(r"^Configuration Revision\s+:\s*(\d+)", feature_vlan, re.MULTILINE)

        self.version_capable: str | None = version_capable.group(1) if version_capable else None  # "1 to 3"
        self.version: int | None = int(version.group(1)) if version else None  # the version running
        self.domain: str | None = domain.group(1) if domain else None  # "" = no domain (printed empty)
        self.pruning_enabled: bool | None = pruning.group(1) == "Enabled" if pruning else None
        self.traps_enabled: bool | None = traps.group(1) == "Enabled" if traps else None
        self.last_modified_by: str | None = modified.group(1) if modified else None  # an IP, "0.0.0.0"
        # "12-7-26 12:42:51" = month-day-year (verified on SW1), kept as printed
        self.last_modified_at: str | None = modified.group(2) if modified else None
        self.mode: str | None = mode.group(1) if mode else None  # "Server", "Client", "Transparent", "Off"
        self.revision: int | None = int(revision.group(1)) if revision else None  # higher wins in a domain


class ParseShowPrivilege:
    """The facts from 'show privilege': the privilege level the SSH user has in this session (0-15).
    Below 15, show running-config can leave lines out, so rules that look for a missing line can't
    trust it.

    At level 0 'show' isn't allowed, so the device prints "% Invalid input" instead (not verified on a
    device): level is then None, the same as for any output without the line."""

    def __init__(self, output: str) -> None:
        """Read the level from the raw output of 'show privilege'. Never raises.
        level is None when the line isn't printed, or when its number isn't 0-15."""
        # "Current privilege level is 15"
        match = re.search(r"^Current privilege level is (\d+)\s*$", output, re.MULTILINE)
        self.level: int | None = None
        if match:
            level = int(match.group(1))
            if 0 <= level <= 15:  # the same range Host checks for privilege_level
                self.level = level
