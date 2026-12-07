"""Tests for netaudit/connection.py. No lab needed: NetauditSSH is replaced by FakeSession, or doesn't connect."""

import base64
from typing import Any

import paramiko
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from netmiko.exceptions import NetmikoAuthenticationException, NetmikoTimeoutException, ReadTimeout, WriteException

from netaudit import connection as connection_module
from netaudit.connection import (
    READ_COMMANDS,
    CommandFailed,
    ConnectFailed,
    Connection,
    HostKeyPolicy,
    NetauditSSH,
)
from netaudit.host import Host


def always_yes(ip: str, fingerprint: str) -> bool:
    """A confirm function that trusts every device, for tests."""
    return True


class FakeSession:
    """Stands in for NetauditSSH: remembers its arguments and whether it was closed."""

    def __init__(self, host_key_policy: HostKeyPolicy, **netmiko_args: Any) -> None:
        """Remember the arguments instead of connecting."""
        self.host_key_policy = host_key_policy
        self.args = netmiko_args
        self.disconnected = False
        self.sent: list[str] = []  # commands given to send_command, in order

    def send_command(self, command: str) -> str:
        """Remember the command and return made-up output."""
        self.sent.append(command)
        return f"output of {command}"

    def disconnect(self) -> None:
        """Remember that the session was closed."""
        self.disconnected = True


@pytest.fixture
def fake_connect(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make Connection create a FakeSession instead of connecting with Netmiko."""
    monkeypatch.setattr(connection_module, "NetauditSSH", FakeSession)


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
            "system_host_keys": False,
            "alt_host_keys": False,
        }


def test_entering_gives_the_session_a_policy_for_this_connection(fake_connect: None) -> None:
    """The session checks device keys with a HostKeyPolicy that reads this Connection's host and settings."""
    with Connection(Host("192.0.2.11", "auditor", "fake-login"), 22, 10, False, None) as connection:
        session = connection._session
        assert isinstance(session, FakeSession)
        assert isinstance(session.host_key_policy, HostKeyPolicy)
        assert session.host_key_policy.connection is connection


def test_netaudit_ssh_puts_our_policy_on_the_paramiko_client() -> None:
    """_build_ssh_client gives Paramiko our policy instead of Netmiko's, and loads no keys from files.

    auto_connect=False is Netmiko's own switch to create the session without connecting."""
    policy = HostKeyPolicy(Connection(Host("192.0.2.11", "auditor", "fake-login"), 22, 10, False, None))
    session = NetauditSSH(
        policy, device_type="cisco_ios", host="192.0.2.11", username="auditor", password="fake-login",
        system_host_keys=False, alt_host_keys=False, auto_connect=False,
    )
    client = session._build_ssh_client()
    assert client._policy is policy  # Paramiko keeps the policy in _policy
    assert len(client.get_host_keys()) == 0  # no stored keys, so Paramiko asks the policy every time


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


def test_run_sends_an_allowed_command_and_returns_its_output(fake_connect: None) -> None:
    """A command from READ_COMMANDS is sent once, and the device's output comes back."""
    with Connection(Host("192.0.2.11", "auditor", "fake-login"), 22, 10, False, None) as connection:
        session = connection._session
        assert isinstance(session, FakeSession)
        assert connection.run("show version") == "output of show version"
        assert session.sent == ["show version"]


@pytest.mark.parametrize("command", ["reload", "show version\nreload", "show version ", "SHOW VERSION", ""])
def test_run_refuses_anything_not_exactly_in_read_commands_and_sends_nothing(
    fake_connect: None, command: str
) -> None:
    """Only exact matches pass: a second line, extra space or other case is refused before reaching the device."""
    with Connection(Host("192.0.2.11", "auditor", "fake-login"), 22, 10, False, None) as connection:
        session = connection._session
        assert isinstance(session, FakeSession)
        with pytest.raises(ValueError, match="not an allowed read command"):
            connection.run(command)
        assert session.sent == []


def test_run_outside_the_with_block_raises_runtime_error() -> None:
    """Without an open session there is nothing to send to."""
    connection = Connection(Host("192.0.2.11", "auditor", "fake-login"), 22, 10, False, None)
    with pytest.raises(RuntimeError, match="not open"):
        connection.run("show version")


class FailingSession(FakeSession):
    """A session whose send_command raises the given error, like a device that stopped answering."""

    def __init__(self, error: Exception) -> None:
        """Remember the error to raise. No policy or arguments: the test puts it on the connection itself."""
        super().__init__(None)  # type: ignore[arg-type]
        self.error = error

    def send_command(self, command: str) -> str:
        """Remember the command, then fail."""
        self.sent.append(command)
        raise self.error


def open_connection_with(session: FakeSession) -> Connection:
    """Return a Connection that acts as if it were inside 'with', using this session."""
    connection = Connection(Host("192.0.2.11", "auditor", "fake-login"), 22, 10, False, None)
    connection._session = session  # type: ignore[assignment]
    return connection


@pytest.mark.parametrize(
    "error", [ReadTimeout("no prompt"), WriteException("send failed"), OSError("Socket is closed")]
)
def test_a_failed_command_raises_command_failed_and_closes_the_session(error: Exception) -> None:
    """Netmiko's errors come out as our one type, with the original attached, and the session is closed."""
    session = FailingSession(error)
    connection = open_connection_with(session)
    with pytest.raises(CommandFailed, match="'show version' on 192.0.2.11 failed") as caught:
        connection.run("show version")
    assert caught.value.__cause__ is error  # raise ... from error
    assert session.disconnected
    assert connection._session is None


def test_after_a_failed_command_no_more_commands_are_sent() -> None:
    """The closed session refuses the next command, so a late answer can't be taken as its output."""
    session = FailingSession(ReadTimeout("no prompt"))
    connection = open_connection_with(session)
    with pytest.raises(CommandFailed):
        connection.run("show version")
    with pytest.raises(RuntimeError, match="not open"):
        connection.run("show version")
    assert session.sent == ["show version"]


def test_a_disconnect_that_fails_on_a_dead_socket_still_gives_command_failed() -> None:
    """Closing an already dead session can raise OSError. That mustn't hide CommandFailed."""

    class DeadSession(FailingSession):
        """Fails to send, and fails to close."""

        def disconnect(self) -> None:
            """The socket is gone."""
            raise OSError("Socket is closed")

    connection = open_connection_with(DeadSession(ReadTimeout("no prompt")))
    with pytest.raises(CommandFailed):
        connection.run("show version")
    assert connection._session is None


def test_an_error_that_isnt_from_the_network_is_not_turned_into_command_failed() -> None:
    """Only sending and reading problems become CommandFailed. Anything else is a bug and comes out as it is."""
    connection = open_connection_with(FailingSession(TypeError("a bug")))
    with pytest.raises(TypeError):
        connection.run("show version")


def new_device_key() -> paramiko.PKey:
    """Return a new Ed25519 public key as Paramiko gives it to a policy, like one a device sends."""
    public_key = Ed25519PrivateKey.generate().public_key()
    text = public_key.public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()
    key_type, key_data = text.split(" ")  # "ssh-ed25519 AAAA..."
    return paramiko.PKey.from_type_string(key_type, base64.b64decode(key_data))


class FakeDsaKey:
    """Stands in for an ssh-dss key, which Paramiko 5 can't even load any more."""

    fingerprint = "SHA256:fake"

    def get_name(self) -> str:
        """The key type."""
        return "ssh-dss"

    def get_base64(self) -> str:
        """The key data (any valid base64 will do)."""
        return "AAAA"


class RecordingConfirm:
    """A confirm function that gives a fixed answer and remembers what it was asked."""

    def __init__(self, answer: object) -> None:
        """Answer every question with answer."""
        self.answer = answer
        self.calls: list[tuple[str, str]] = []

    def __call__(self, ip: str, fingerprint: str) -> object:
        """Remember the question, return the fixed answer. __call__ makes the object callable like a function."""
        self.calls.append((ip, fingerprint))
        return self.answer


def policy_for(accept: bool, confirm: Any, stored_key: paramiko.PKey | None = None) -> HostKeyPolicy:
    """Return a HostKeyPolicy for a Connection to 192.0.2.11 with these settings, and stored_key stored on the host."""
    stored = f"{stored_key.get_name()} {stored_key.get_base64()}" if stored_key is not None else None
    host = Host("192.0.2.11", "auditor", "fake-login", ssh_host_public_key=stored)
    return HostKeyPolicy(Connection(host, 22, 10, accept, confirm))


def test_project_setting_accepts_without_asking() -> None:
    """With accept_unknown_host_keys, the key is recorded and nobody is asked."""
    confirm = RecordingConfirm(False)
    policy = policy_for(True, confirm)
    key = new_device_key()
    policy.missing_host_key(paramiko.SSHClient(), "192.0.2.11", key)
    assert policy.connection.new_host_public_key == f"ssh-ed25519 {key.get_base64()}"
    assert confirm.calls == []


def test_user_saying_yes_accepts_and_records_the_key() -> None:
    """The user is asked with the host's IP and the SHA256 fingerprint, and yes records the key."""
    confirm = RecordingConfirm(True)
    policy = policy_for(False, confirm)
    key = new_device_key()
    policy.missing_host_key(paramiko.SSHClient(), "192.0.2.11", key)
    assert confirm.calls == [("192.0.2.11", key.fingerprint)]
    assert key.fingerprint.startswith("SHA256:")
    assert policy.connection.new_host_public_key == f"ssh-ed25519 {key.get_base64()}"


@pytest.mark.parametrize("answer", [False, "no", 1, None])
def test_anything_but_true_from_the_user_refuses(answer: object) -> None:
    """Only True trusts the key: no, or a wrong value from a buggy confirm function, refuses and records nothing."""
    policy = policy_for(False, RecordingConfirm(answer))
    with pytest.raises(paramiko.SSHException, match="was not trusted"):
        policy.missing_host_key(paramiko.SSHClient(), "192.0.2.11", new_device_key())
    assert policy.connection.new_host_public_key is None


def test_nobody_to_ask_refuses() -> None:
    """Without the project setting and without a confirm function, an unknown key is refused."""
    policy = policy_for(False, None)
    with pytest.raises(paramiko.SSHException, match="was not trusted"):
        policy.missing_host_key(paramiko.SSHClient(), "192.0.2.11", new_device_key())
    assert policy.connection.new_host_public_key is None


def test_the_user_is_asked_with_the_hosts_ip_not_paramikos_hostname() -> None:
    """With port 2222 Paramiko passes "[192.0.2.11]:2222", but the question shows the plain IP."""
    confirm = RecordingConfirm(True)
    policy = policy_for(False, confirm)
    policy.missing_host_key(paramiko.SSHClient(), "[192.0.2.11]:2222", new_device_key())
    assert confirm.calls[0][0] == "192.0.2.11"


def test_a_key_type_netaudit_doesnt_accept_is_refused_even_when_trusting_all() -> None:
    """ssh-dss is broken: refused before the project setting or the user is even considered."""
    confirm = RecordingConfirm(True)
    policy = policy_for(True, confirm)
    with pytest.raises(paramiko.SSHException, match="ssh-dss"):
        policy.missing_host_key(paramiko.SSHClient(), "192.0.2.11", FakeDsaKey())  # type: ignore[arg-type]
    assert confirm.calls == []
    assert policy.connection.new_host_public_key is None

def test_the_stored_key_is_accepted_without_asking_or_recording() -> None:
    """The device sends the key stored on the host: it is the real device, so it connects quietly."""
    confirm = RecordingConfirm(False)
    key = new_device_key()
    policy = policy_for(False, confirm, stored_key=key)
    policy.missing_host_key(paramiko.SSHClient(), "192.0.2.11", key)
    assert confirm.calls == []
    assert policy.connection.new_host_public_key is None  # nothing new to store


def test_a_changed_key_is_refused_even_when_trusting_all_and_the_user_says_yes() -> None:
    """A key that differs from the stored one could be a MITM: refused, nobody asked, nothing recorded."""
    confirm = RecordingConfirm(True)
    policy = policy_for(True, confirm, stored_key=new_device_key())
    with pytest.raises(paramiko.SSHException, match="CHANGED"):
        policy.missing_host_key(paramiko.SSHClient(), "192.0.2.11", new_device_key())  # a different key
    assert confirm.calls == []
    assert policy.connection.new_host_public_key is None

def failing_to_connect(error: Exception) -> type:
    """Return a stand-in for NetauditSSH that fails to connect with error, as Netmiko would."""

    class FailingToConnect:
        """Raises while being created, like NetauditSSH when connecting or logging in fails."""

        def __init__(self, host_key_policy: HostKeyPolicy, **netmiko_args: Any) -> None:
            """Fail right away."""
            raise error

    return FailingToConnect


@pytest.mark.parametrize(
    "error, first_line",
    [
        (NetmikoTimeoutException("TCP connection to device failed.\n\nCommon causes ..."), "TCP connection"),
        (NetmikoAuthenticationException("Authentication to device failed.\n\nCommon causes ..."), "Authentication"),
        (ReadTimeout("Pattern not detected"), "Pattern not detected"),
        (ValueError("Router prompt not found: ''"), "Router prompt not found"),
        (OSError("Socket is closed"), "Socket is closed"),
    ],
)
def test_a_failed_connect_raises_connect_failed_with_the_first_line(
    monkeypatch: pytest.MonkeyPatch, error: Exception, first_line: str
) -> None:
    """Every way Netmiko can fail becomes our one type, with a short reason and the original attached."""
    monkeypatch.setattr(connection_module, "NetauditSSH", failing_to_connect(error))
    connection = Connection(Host("192.0.2.11", "auditor", "fake-login"), 22, 10, False, None)
    with pytest.raises(ConnectFailed, match=f"Could not connect to 192.0.2.11: {first_line}") as caught:
        with connection:
            pass
    assert "Common causes" not in str(caught.value)  # only the first line
    assert caught.value.__cause__ is error
    assert connection._session is None


def test_a_failed_connect_with_no_message_names_the_error_type(monkeypatch: pytest.MonkeyPatch) -> None:
    """An error without text still gives a reason."""
    monkeypatch.setattr(connection_module, "NetauditSSH", failing_to_connect(OSError()))
    with pytest.raises(ConnectFailed, match="Could not connect to 192.0.2.11: OSError"):
        with Connection(Host("192.0.2.11", "auditor", "fake-login"), 22, 10, False, None):
            pass


def test_an_error_that_isnt_from_connecting_is_not_turned_into_connect_failed(monkeypatch: pytest.MonkeyPatch) -> None:
    """Only connection problems become ConnectFailed. A bug comes out as it is."""
    monkeypatch.setattr(connection_module, "NetauditSSH", failing_to_connect(TypeError("a bug")))
    with pytest.raises(TypeError):
        with Connection(Host("192.0.2.11", "auditor", "fake-login"), 22, 10, False, None):
            pass


def test_show_interfaces_switchport_is_a_read_command() -> None:
    """It only shows each port's switchport settings and state, so it may always be sent."""
    assert "show interfaces switchport" in READ_COMMANDS


def test_show_cdp_neighbors_detail_is_a_read_command() -> None:
    """It only lists the neighbors CDP sees, so it may always be sent."""
    assert "show cdp neighbors detail" in READ_COMMANDS


def test_show_interfaces_is_a_read_command() -> None:
    """It only shows each interface's state, settings and counters, so it may always be sent."""
    assert "show interfaces" in READ_COMMANDS


def test_show_vlan_is_a_read_command() -> None:
    """It only lists the VLANs and their access ports, so it may always be sent."""
    assert "show vlan" in READ_COMMANDS


def test_show_spanning_tree_is_a_read_command() -> None:
    """It only shows each VLAN's spanning tree, so it may always be sent."""
    assert "show spanning-tree" in READ_COMMANDS


def test_show_vtp_status_is_a_read_command() -> None:
    """It only shows the switch's VTP settings, so it may always be sent."""
    assert "show vtp status" in READ_COMMANDS
