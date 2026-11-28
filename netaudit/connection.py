"""SSH to one Cisco device. The only code in netaudit that talks to the network.

It never asks the user anything itself: the caller passes a function for the one question
it may need (trust a device seen for the first time?)."""

from collections.abc import Callable
from types import TracebackType

from netmiko import BaseConnection, ConnectHandler

from netaudit.host import Host

# Asks the user whether to trust a device seen for the first time.
# Gets the device's IP and its public key's fingerprint, returns True to trust it.
ConfirmHostKey = Callable[[str, str], bool]


class Connection:
    """One SSH session to one host. Use it with 'with', so it is always closed:

        with Connection(host, port, timeout, confirm_host_key) as connection:
            output = connection.run("show version")
    """

    def __init__(self, host: Host, port: int, timeout: int, confirm_host_key: ConfirmHostKey | None) -> None:
        """Keep what is needed to connect. Touches no network.

        port and timeout come from the project's settings. confirm_host_key None means nobody can be
        asked, so an unknown device is refused unless the host accepts unknown keys by itself."""
        self.host = host
        self.port = port
        self.timeout = timeout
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
