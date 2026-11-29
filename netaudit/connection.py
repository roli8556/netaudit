"""SSH to one Cisco device. The only code in netaudit that talks to the network.

It never asks the user anything itself: the caller passes a function for the one question
it may need (trust a device seen for the first time?)."""

from collections.abc import Callable
from types import TracebackType

import paramiko
from netmiko import BaseConnection, ConnectHandler

from netaudit.host import Host, is_valid_host_public_key

# Asks the user whether to trust a device seen for the first time.
# Gets the device's IP and its public key's fingerprint, returns True to trust it.
# ConfirmHostKey is a just a short name for a type of function that takes two strings and returns a bool. Will be used to pass a function to the Connection constructor, so it can ask the user whether to trust a device seen for the first time.
ConfirmHostKey = Callable[[str, str], bool]


class Connection:
    """One SSH session to one host. Use it with 'with', so it is always closed:

        with Connection(host, port, timeout, accept_unknown_host_keys, confirm_host_key) as connection:
            output = connection.run("show version")
    """

    def __init__(
        self,
        host: Host,
        port: int,
        timeout: int,
        accept_unknown_host_keys: bool,
        confirm_host_key: ConfirmHostKey | None,
    ) -> None:
        """Keep what is needed to connect. Touches no network.

        port, timeout and accept_unknown_host_keys come from the project's settings. accept_unknown_host_keys
        True trusts a device seen for the first time without asking. confirm_host_key None means nobody can be
        asked, so then an unknown device is refused unless accept_unknown_host_keys is True.
        A key that changed since it was stored is always refused."""
        self.host = host
        self.port = port
        self.timeout = timeout
        self.accept_unknown_host_keys = accept_unknown_host_keys
        self.confirm_host_key = confirm_host_key
        # Set when a device's unknown public key was accepted, for the caller to store on the host
        self.new_host_public_key: str | None = None
        self._session: BaseConnection | None = None  # the open Netmiko session, None when closed

    def __enter__(self) -> "Connection":
        """Connect, log in and turn off paging. Returns this Connection.

        For now every device is refused: no stored public keys are loaded yet, and unknown devices are rejected."""
        # ConnectHandler connects right away. Netmiko raises its own errors if that fails.
        self._session = ConnectHandler(
            device_type="cisco_ios",
            host=self.host.ip,
            port=self.port,
            username=self.host.ssh_username,
            password=self.host.ssh_password,
            secret=self.host.enable_password or "",  # Netmiko wants text, "" means no enable password
            conn_timeout=self.timeout,
            use_keys=False,  # log in with the password only, never the user's own SSH key files
            allow_agent=False,  # or the keys in the user's SSH agent
            ssh_strict=True,  # refuse unknown devices, never Netmiko's default "accept anything"
        )
        return self

    def __exit__(
        self, exc_type: type[BaseException] | None, exc: BaseException | None, traceback: TracebackType | None
    ) -> None:
        """Close the session, also when the 'with' block ended with an error.

        The three arguments say why the block ended (all None if it ended normally). Closing doesn't
        depend on that, so they're not used. Returns None, so an error from the block isn't hidden."""
        if self._session is not None:
            self._session.disconnect()
            self._session = None

    def run(self, command: str) -> str:
        """Send one read-only command and return its output as text."""
        raise NotImplementedError("Running commands is not written yet")


class HostKeyPolicy(paramiko.MissingHostKeyPolicy):
    """Decides whether to trust the public key a device sends, on every connection.

    netaudit loads no keys into Paramiko, so Paramiko asks this policy every time, and all the rules are here:
    a stored key must match exactly, a changed one is always refused, and an unknown one is trusted by the
    project setting or the user. Returning accepts the key, raising refuses it and stops the connection."""

    def __init__(self, connection: Connection) -> None:
        """Keep the Connection: its settings decide, and an accepted key is recorded on it."""
        self.connection = connection

    def missing_host_key(self, client: paramiko.SSHClient, hostname: str, key: paramiko.PKey) -> None:
        """Accept the key if it is the stored one, or if it is unknown and the project or the user trusts it.
        Else raise SSHException.

        Called by Paramiko. hostname is not used: with a port other than 22 it is "[ip]:port", and the
        host's own IP is what the user knows. An accepted unknown key is put in connection.new_host_public_key."""
        ip = self.connection.host.ip
        key_text = f"{key.get_name()} {key.get_base64()}"  # "type base64", as Host stores it
        if not is_valid_host_public_key(key_text):  # same rule as Host, so e.g. ssh-dss is refused here too
            raise paramiko.SSHException(f"Host key of {ip} has a type netaudit doesn't accept: {key.get_name()}")
        stored = self.connection.host.ssh_host_public_key
        if stored is not None:
            if key_text == stored:
                return  # the same key as before: the real device
            # Never asked and never trusted by the setting: someone may be posing as the device (MITM)
            raise paramiko.SSHException(f"Host key of {ip} CHANGED since it was stored: possible man-in-the-middle")
        # Nothing stored yet: the first connection
        if self.connection.accept_unknown_host_keys:
            trusted = True
        elif self.connection.confirm_host_key is not None:
            # Asks the user whether to trust a device seen for the first time.
            # The function that is passed is a simple menu function that prints the fingerprint and asks yes/no. It returns True to trust it.
            trusted = self.connection.confirm_host_key(ip, key.fingerprint)  # "SHA256:...", as ssh shows it
        else:
            trusted = False  # nobody to ask
        if trusted is not True:  # only True trusts: a buggy confirm function returning "no" is truthy
            raise paramiko.SSHException(f"Unknown host key of {ip} was not trusted")
        self.connection.new_host_public_key = key_text