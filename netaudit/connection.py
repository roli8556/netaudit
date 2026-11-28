"""SSH to one Cisco device. The only code in netaudit that talks to the network.

It never asks the user anything itself: the caller passes a function for the one question
it may need (trust a device seen for the first time?)."""

from collections.abc import Callable
from types import TracebackType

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

    def __enter__(self) -> "Connection":
        """Connect, check the device's identity, log in and turn off paging. Returns this Connection."""
        raise NotImplementedError("Connecting is not written yet")

    def __exit__(
        self, exc_type: type[BaseException] | None, exc: BaseException | None, traceback: TracebackType | None
    ) -> None:
        """Close the session, also when the 'with' block ended with an error."""
        raise NotImplementedError("Closing is not written yet")

    def run(self, command: str) -> str:
        """Send one read-only command and return its output as text."""
        raise NotImplementedError("Running commands is not written yet")
