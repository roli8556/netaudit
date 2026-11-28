"""Tests for netaudit/connection.py."""

from netaudit.connection import Connection
from netaudit.host import Host


def always_yes(ip: str, fingerprint: str) -> bool:
    """A confirm function that trusts every device, for tests."""
    return True


def test_connection_keeps_what_it_needs_to_connect() -> None:
    """Creating a Connection only stores its arguments: it doesn't connect yet."""
    host = Host("192.0.2.11", "auditor", "fake-login")
    connection = Connection(host, 22, 10, always_yes)
    assert connection.host is host
    assert connection.port == 22
    assert connection.timeout == 10
    assert connection.confirm_host_key is always_yes


def test_connection_starts_without_a_new_host_public_key() -> None:
    """Nothing has been learned from the device before connecting."""
    connection = Connection(Host("192.0.2.11", "auditor", "fake-login"), 22, 10, None)
    assert connection.new_host_public_key is None
