"""A single host in a project."""

import base64
import binascii
import ipaddress
from dataclasses import dataclass, field

# The SSH host key types netaudit accepts. DSA (ssh-dss) is left out on purpose: it is broken.
HOST_KEY_TYPES = {"ssh-rsa", "ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521"}


@dataclass
class Host:
    """One switch or router, with what is needed to log in to it over SSH."""

    ip: str
    ssh_username: str
    # repr=False keeps secrets out of print(), logs and error messages
    ssh_password: str = field(repr=False)
    hostname: str | None = None  # None until read from the device by the parser
    enable_password: str | None = field(default=None, repr=False)
    privilege_level: int | None = None  # what the SSH user gets at login (0-15), None until read from the device
    # What the device says this login can run. Information only: never send commands taken from it
    available_commands: list[str] | None = None  # None means not checked yet
    # True: on the first connection, answer yes to "trust this unknown SSH host key?" without asking.
    # A host key that changed since it was stored is always refused, whatever this says (could be a MITM).
    accept_unknown_host_key: bool = False
    # The device's public SSH key, "type base64" as in known_hosts, e.g. "ssh-rsa AAAA...". Proves the device
    # is the real one. Public, not a secret. None until the first connection stores it.
    # SSH and Paramiko call it the "host key" (HostKeys, BadHostKeyException).
    ssh_host_public_key: str | None = None

    def __post_init__(self) -> None:
        """Check host data for validity. Raises ValueError if invalid."""
        # Type checks come first: 'or' stops at the first true part, so a wrong type never
        # reaches the comparison. type() is not int also rejects True and False, isinstance wouldn't.
        # None means not read yet, so only a level that is set is checked.
        level = self.privilege_level
        if level is not None and (type(level) is not int or not 0 <= level <= 15):
            raise ValueError(f"Privilege level must be a whole number from 0 to 15, got {self.privilege_level!r}")
        if not isinstance(self.ip, str):
            raise ValueError(f"IP address must be text, got {self.ip!r}")
        try:
            ipaddress.IPv4Address(self.ip)  # IPv4 only for now
        except ValueError as error:
            raise ValueError(f"Invalid IPv4 address: {self.ip!r}") from error
        if not isinstance(self.ssh_username, str) or not self.ssh_username.strip():
            raise ValueError("SSH username cannot be empty")
        if not self.ssh_username.isprintable():
            raise ValueError(f"SSH username contains a control character: {self.ssh_username!r}")
        # Passwords are typed into the device's CLI, so a line break in one could send a second command.
        # The messages never show the password itself.
        if not isinstance(self.ssh_password, str) or not self.ssh_password:
            raise ValueError("SSH password cannot be empty")
        if not self.ssh_password.isprintable():
            raise ValueError("SSH password contains a control character, such as a line break")
        if self.enable_password is not None:
            if not isinstance(self.enable_password, str) or not self.enable_password:
                raise ValueError("Enable password must be text, or None for no enable password")
            if not self.enable_password.isprintable():
                raise ValueError("Enable password contains a control character, such as a line break")
        if self.hostname is not None and not is_valid_hostname(self.hostname):
            raise ValueError(f"Invalid hostname: {self.hostname!r}")
        if self.available_commands is not None:
            if not isinstance(self.available_commands, list):
                raise ValueError(f"Available commands must be a list, got {self.available_commands!r}")
            for command in self.available_commands:
                if not isinstance(command, str):
                    raise ValueError(f"Available commands must be text, got {command!r}")
        # type() is not bool, so "yes" or 1 in a hosts.enc is refused instead of being taken as true
        if type(self.accept_unknown_host_key) is not bool:
            raise ValueError(f"Accept unknown host key must be True or False, got {self.accept_unknown_host_key!r}")
        if self.ssh_host_public_key is not None and not is_valid_host_public_key(self.ssh_host_public_key):
            raise ValueError(f"Invalid SSH host public key: {self.ssh_host_public_key!r}")


def is_valid_hostname(name: object) -> bool:
    """Return True if name follows Cisco's hostname rules.

    It must start with a letter, end with a letter or digit, contain only the letters a-z and A-Z,
    digits and hyphens, and be at most 63 characters. Also for the parser, as device output is untrusted."""
    if not isinstance(name, str) or not 1 <= len(name) <= 63:
        return False
    if not name.isascii():  # isalpha() and isalnum() would also accept letters like å
        return False
    if not name[0].isalpha() or not name[-1].isalnum():
        return False
    for character in name:
        if not (character.isalnum() or character == "-"):
            return False
    return True


def is_valid_host_public_key(key: object) -> bool:
    """Return True if key looks like an SSH public key: "type base64", as in a known_hosts file.

    The type must be one of HOST_KEY_TYPES and the second part valid base64. Whether the key itself
    is usable is checked by the SSH library when it reads it."""
    if not isinstance(key, str):
        return False
    parts = key.split(" ")
    if len(parts) != 2:
        return False
    key_type, key_data = parts
    if key_type not in HOST_KEY_TYPES or not key_data:
        return False
    try:
        base64.b64decode(key_data, validate=True)  # validate=True refuses characters outside base64
    except binascii.Error:
        return False
    return True
