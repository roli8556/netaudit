"""Tests for netaudit/connection.py. No lab needed: ConnectHandler is replaced by FakeSession."""

from typing import Any

import pytest

from netaudit import connection as connection_module
from netaudit.connection import Connection
from netaudit.host import Host


def always_yes(ip: str, fingerprint: str) -> bool:
    """A confirm function that trusts every device, for tests."""
    return True


class FakeSession:
    """Stands in for Netmiko's session: remembers its arguments and whether it was closed."""

    def __init__(self, **netmiko_args: Any) -> None:
        """Remember the arguments instead of connecting."""
        self.args = netmiko_args
        self.disconnected = False

    def disconnect(self) -> None:
        """Remember that the session was closed."""
        self.disconnected = True


@pytest.fixture
def fake_connect(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make Connection create a FakeSession instead of connecting with Netmiko."""
    monkeypatch.setattr(connection_module, "ConnectHandler", FakeSession)


def test_connection_keeps_what_it_needs_to_connect() -> None:
    """Creating a Connection only stores its arguments: it doesn't connect yet."""
    host = Host("192.0.2.11", "auditor", "fake-login")
    connection = Connection(host, 22, 10, True, always_yes)
    assert connection.host is host
    assert connection.port == 22
    assert connection.timeout == 10
    assert connection.accept_unknown_host_keys is True
    assert connection.confirm_host_key is always_yes


def test_connection_starts_without_a_new_host_public_key() -> None:
    """Nothing has been learned from the device before connecting."""
    connection = Connection(Host("192.0.2.11", "auditor", "fake-login"), 22, 10, False, None)
    assert connection.new_host_public_key is None


def test_entering_connects_with_the_hosts_login_and_safe_settings(fake_connect: None) -> None:
    """The session gets the host's login and the project's port and timeout, and never accepts unknown devices."""
    host = Host("192.0.2.11", "auditor", "fake-login", enable_password="fake-enable")
    with Connection(host, 2222, 7, False, None) as connection:
        session = connection._session
        assert isinstance(session, FakeSession)
        assert session.args == {
            "device_type": "cisco_ios",
            "host": "192.0.2.11",
            "port": 2222,
            "username": "auditor",
            "password": "fake-login",
            "secret": "fake-enable",
            "conn_timeout": 7,
            "use_keys": False,
            "allow_agent": False,
            "ssh_strict": True,
        }


def test_leaving_the_with_block_closes_the_session(fake_connect: None) -> None:
    """__exit__ disconnects, so no session stays open on the device."""
    with Connection(Host("192.0.2.11", "auditor", "fake-login"), 22, 10, False, None) as connection:
        session = connection._session
    assert isinstance(session, FakeSession) and session.disconnected
    assert connection._session is None


def test_an_error_in_the_with_block_still_closes_the_session_and_is_not_hidden(fake_connect: None) -> None:
    """__exit__ runs on the way out of an error, and the error carries on to the caller."""
    with pytest.raises(ValueError, match="inside the block"):
        with Connection(Host("192.0.2.11", "auditor", "fake-login"), 22, 10, False, None) as connection:
            session = connection._session
            raise ValueError("inside the block")
    assert isinstance(session, FakeSession) and session.disconnected
