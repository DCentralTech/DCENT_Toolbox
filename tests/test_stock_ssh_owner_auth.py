# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Owner credentials reach documented stock accounts without losing SSH fallback."""

import asyncio
import json
import traceback

import pytest

from dcent_toolbox.core import detector, installer
from dcent_toolbox.core.credentials import get_credentials
from dcent_toolbox.core.miner import FirmwareType, Miner
from dcent_toolbox.transport import ssh, ssh_session
from dcent_toolbox.transport.ssh import SSHAuthenticationError


OWNER_PASSWORD = "operator-set-test-password"


@pytest.fixture(autouse=True)
def _inline_mocked_transport(monkeypatch):
    # All client operations below are in-memory fakes. Exercise the actual
    # session/auth branches without involving Python 3.14 executor teardown.
    async def inline(function, *args, **kwargs):
        return function(*args, **kwargs)
    monkeypatch.setattr(ssh_session.asyncio, "to_thread", inline)


@pytest.mark.parametrize("firmware", [None, FirmwareType.UNKNOWN, FirmwareType.STOCK_BITMAIN])
def test_owner_password_reaches_documented_stock_miner_account(firmware):
    credentials = get_credentials(firmware, password=OWNER_PASSWORD)
    assert credentials[:2] == [("root", OWNER_PASSWORD), ("miner", OWNER_PASSWORD)]
    assert {user for user, password in credentials if password == OWNER_PASSWORD} == {"root", "miner"}
    assert len(credentials) == len(set(credentials))


@pytest.mark.parametrize("firmware", [FirmwareType.BRAIINSOS, FirmwareType.VNISH, FirmwareType.LUXOS])
def test_known_non_stock_source_keeps_its_owner_password_username(firmware):
    assert [(user, password) for user, password in get_credentials(firmware, password=OWNER_PASSWORD)
            if password == OWNER_PASSWORD] == [("root", OWNER_PASSWORD)]


def _fake_paramiko(monkeypatch, connect, output=None):
    clients = []
    keepalives = []

    class Client:
        def __init__(self):
            self.closed = False
            clients.append(self)

        def connect(self, ip, **options):
            connect(ip, options, len(clients))

        def close(self):
            self.closed = True

        def exec_command(self, command, timeout):
            assert output is not None
            class Stdout:
                def read(self):
                    return output.encode()
            return None, Stdout(), None

        def get_transport(self):
            class Transport:
                def set_keepalive(self, seconds):
                    keepalives.append(seconds)
            return Transport()

    monkeypatch.setattr(ssh_session.paramiko, "SSHClient", Client)
    monkeypatch.setattr(ssh_session, "configure_paramiko_known_hosts", lambda client: None)
    monkeypatch.setattr(ssh, "configure_paramiko_known_hosts", lambda client: None)
    monkeypatch.setattr(ssh_session, "HAS_PARAMIKO", True)
    return clients, keepalives


def _no_node(monkeypatch):
    class NodeMustNotBeNeeded:
        def __init__(self, *args, **kwargs):
            raise AssertionError("Working Paramiko must not depend on Node installation")
    monkeypatch.setattr(ssh_session, "NodeSSHSession", NodeMustNotBeNeeded)


def test_auth_rejection_closes_one_client_without_repeating_legacy_negotiation(monkeypatch, caplog):
    def reject(ip, options, count):
        raise ssh_session.paramiko.AuthenticationException("rejected " + OWNER_PASSWORD)

    clients, _ = _fake_paramiko(monkeypatch, reject)
    session = ssh_session.SSHSession("192.0.2.1", user="miner", password=OWNER_PASSWORD)
    with pytest.raises(SSHAuthenticationError) as failure:
        asyncio.run(session.connect())
    assert len(clients) == 1
    assert clients[0].closed
    assert OWNER_PASSWORD not in str(failure.value)
    assert failure.value.__cause__ is None
    assert OWNER_PASSWORD not in "".join(traceback.format_exception(failure.value))
    assert OWNER_PASSWORD not in caplog.text


def test_legacy_transport_retry_still_works_and_closes_failed_client(monkeypatch):
    def old_dropbear(ip, options, count):
        if count == 1:
            raise ssh_session.paramiko.SSHException("incompatible algorithm")

    clients, keepalives = _fake_paramiko(monkeypatch, old_dropbear)
    session = ssh_session.SSHSession("192.0.2.1")
    asyncio.run(session.connect())
    assert len(clients) == 2
    assert clients[0].closed and not clients[1].closed
    assert keepalives == [15]
    session.close()
    assert clients[1].closed


def test_auth_rejected_after_legacy_retry_is_typed_and_both_clients_close(monkeypatch):
    def old_dropbear(ip, options, count):
        if count == 1:
            raise ssh_session.paramiko.SSHException("incompatible algorithm")
        raise ssh_session.paramiko.AuthenticationException("rejected")

    clients, _ = _fake_paramiko(monkeypatch, old_dropbear)
    with pytest.raises(SSHAuthenticationError):
        asyncio.run(ssh_session.SSHSession("192.0.2.1").connect())
    assert len(clients) == 2
    assert all(client.closed for client in clients)


def test_changed_host_key_still_stops_the_install_connector_before_fallback(monkeypatch):
    class Key:
        def get_base64(self):
            return "test-key"

    def changed(ip, options, count):
        raise ssh_session.paramiko.BadHostKeyException(ip, Key(), Key())

    clients, _ = _fake_paramiko(monkeypatch, changed)
    monkeypatch.setattr(ssh_session, "warn_bad_host_key", lambda ip, error: None)
    _no_node(monkeypatch)
    assert asyncio.run(installer._try_ssh_connect("192.0.2.1", OWNER_PASSWORD)) is None
    assert len(clients) == 1 and clients[0].closed


def test_failed_legacy_reconnect_closes_both_clients(monkeypatch):
    def unavailable(ip, options, count):
        if count == 1:
            raise ssh_session.paramiko.SSHException("incompatible algorithm")
        raise OSError("connection reset")

    clients, _ = _fake_paramiko(monkeypatch, unavailable)
    with pytest.raises(OSError, match="connection reset"):
        asyncio.run(ssh_session.SSHSession("192.0.2.1").connect())
    assert len(clients) == 2 and all(client.closed for client in clients)


def test_install_connector_uses_owner_miner_password_without_optional_node(monkeypatch):
    attempts = []

    def stock(ip, options, count):
        credential = (options["username"], options["password"])
        attempts.append(credential)
        if credential != ("miner", OWNER_PASSWORD):
            raise ssh_session.paramiko.AuthenticationException("root SSH disabled")

    clients, _ = _fake_paramiko(monkeypatch, stock)
    _no_node(monkeypatch)
    session = asyncio.run(installer._try_ssh_connect("192.0.2.1", OWNER_PASSWORD))
    assert session.user == "miner"
    assert attempts == [("root", OWNER_PASSWORD), ("miner", OWNER_PASSWORD)]
    assert clients[0].closed
    session.close()


def test_s9_default_after_three_rejected_accounts_still_uses_working_paramiko(monkeypatch):
    attempts = []

    def stock(ip, options, count):
        credential = (options["username"], options["password"])
        attempts.append(credential)
        if credential != ("root", "admin"):
            raise ssh_session.paramiko.AuthenticationException("rejected")

    _fake_paramiko(monkeypatch, stock)
    _no_node(monkeypatch)
    session = asyncio.run(installer._try_ssh_connect("192.0.2.1"))
    assert session is not None
    assert attempts == get_credentials()[:4]
    assert len(attempts) > installer._MAX_PARAMIKO_DEAD_END_ATTEMPTS
    session.close()


def test_unsupported_password_method_keeps_the_bounded_node_fallback_budget(monkeypatch):
    def unsupported(ip, options, count):
        raise ssh_session.paramiko.BadAuthenticationType("Password method unavailable", ["publickey"])

    clients, _ = _fake_paramiko(monkeypatch, unsupported)
    node_attempts = []
    class WorkingNode:
        def __init__(self, *args, **kwargs):
            node_attempts.append((kwargs["user"], kwargs["password"]))
        async def connect(self):
            pass
    monkeypatch.setattr(ssh_session, "NodeSSHSession", WorkingNode)
    session = asyncio.run(installer._try_ssh_connect("192.0.2.1", OWNER_PASSWORD))
    assert isinstance(session, WorkingNode)
    assert len(clients) == installer._MAX_PARAMIKO_DEAD_END_ATTEMPTS == 3
    assert all(client.closed for client in clients)
    assert node_attempts == [("root", OWNER_PASSWORD)]


def test_root_unsupported_method_does_not_skip_documented_miner_password_auth(monkeypatch):
    attempts = []
    def stock(ip, options, count):
        credential = (options["username"], options["password"])
        attempts.append(credential)
        if options["username"] == "root":
            raise ssh_session.paramiko.BadAuthenticationType("Root accepts keys only", ["publickey"])
        assert credential == ("miner", OWNER_PASSWORD)

    clients, _ = _fake_paramiko(monkeypatch, stock)
    _no_node(monkeypatch)
    session = asyncio.run(installer._try_ssh_connect("192.0.2.1", OWNER_PASSWORD))
    assert session.user == "miner"
    assert attempts == [("root", OWNER_PASSWORD), ("miner", OWNER_PASSWORD)]
    assert clients[0].closed
    session.close()


def test_legacy_negotiation_then_unsupported_auth_is_not_wrong_password(monkeypatch):
    def old_dropbear(ip, options, count):
        if count == 1:
            raise ssh_session.paramiko.SSHException("incompatible algorithm")
        raise ssh_session.paramiko.BadAuthenticationType("Password method unavailable", ["publickey"])

    clients, _ = _fake_paramiko(monkeypatch, old_dropbear)
    with pytest.raises(ssh_session.paramiko.BadAuthenticationType):
        asyncio.run(ssh_session.SSHSession("192.0.2.1").connect())
    assert len(clients) == 2 and all(client.closed for client in clients)


def test_explicit_custom_username_list_remains_exact(monkeypatch):
    attempts = []

    def account(ip, options, count):
        attempts.append((options["username"], options["password"]))

    _fake_paramiko(monkeypatch, account)
    _no_node(monkeypatch)
    session = asyncio.run(installer._try_ssh_connect(
        "192.0.2.1", OWNER_PASSWORD,
        credentials=[("operator", "supplied-account-password")],
        include_stock_s9_default=False,
    ))
    assert attempts == [("operator", "supplied-account-password")]
    session.close()


def test_auth_attempts_remain_bounded_by_exact_deduplicated_list(monkeypatch):
    attempts = []

    def rejected(ip, options, count):
        attempts.append((options["username"], options["password"]))
        raise ssh_session.paramiko.AuthenticationException("rejected")

    _fake_paramiko(monkeypatch, rejected)
    class WorkingNode:
        def __init__(self, *args, **kwargs):
            pass
        async def connect(self):
            pass
    monkeypatch.setattr(ssh_session, "NodeSSHSession", WorkingNode)
    asyncio.run(installer._try_ssh_connect("192.0.2.1", OWNER_PASSWORD))
    assert attempts == get_credentials(password=OWNER_PASSWORD)
    assert len(attempts) <= 8


def test_cli_detector_reaches_custom_stock_miner_account_and_redacts_password(monkeypatch):
    attempts = []

    async def port(ip, number):
        return number == 22

    def stock(ip, options, count):
        credential = (options["username"], options["password"])
        attempts.append(credential)
        if credential != ("miner", OWNER_PASSWORD):
            raise ssh_session.paramiko.AuthenticationException("root SSH disabled")

    async def unavailable(*args):
        return None

    _fake_paramiko(monkeypatch, stock,
                   output="FW=stock\nARCH=armv7l\nSOC=am335x\nDT_MODEL=TI AM335x BeagleBone Black\n")
    # Detector uses the real ssh_command -> _paramiko_exec stack. Only
    # optional external processes are unavailable, as on a core-only install.
    monkeypatch.setattr(ssh, "_node_ssh_exec", unavailable)
    monkeypatch.setattr(ssh, "_sshpass_exec", unavailable)
    monkeypatch.setattr(detector, "check_port", port)
    miner = asyncio.run(detector.detect_firmware(Miner(ip="192.0.2.1"), password=OWNER_PASSWORD))
    assert miner.firmware is FirmwareType.STOCK_BITMAIN
    assert miner.platform.board_family == "am3-bb"
    assert miner.credentials == ("miner", OWNER_PASSWORD)
    assert attempts == [("root", OWNER_PASSWORD), ("miner", OWNER_PASSWORD)]
    assert OWNER_PASSWORD not in json.dumps(miner.to_dict())
    _no_node(monkeypatch)
    session = asyncio.run(installer._try_ssh_connect(miner.ip, OWNER_PASSWORD))
    assert session.user == "miner"
    assert attempts[2:] == [("root", OWNER_PASSWORD), ("miner", OWNER_PASSWORD)]
    session.close()
