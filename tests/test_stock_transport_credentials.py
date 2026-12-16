# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Stock S21 Hydro's HTTP and non-root SSH credentials remain independent."""

import asyncio
import io
import json
import logging

import pytest
from rich.console import Console

from dcent_toolbox.backends import stock_antminer
from dcent_toolbox.cli.output import (
    format_detect_csv, format_miners_csv, format_miners_json, format_miners_table,
)
from dcent_toolbox.core import detector
from dcent_toolbox.core.miner import FirmwareType, Miner


HTTP_LOGIN = ("root", "operator-web-test-password")
SSH_LOGIN = ("miner", "miner")


def test_stock_discovery_then_backend_metadata_reuses_independent_authenticated_http(monkeypatch):
    http_attempts = []

    async def ports(ip, port):
        return port in {80, 22}

    async def web(url, **options):
        credential = (options.get("username"), options.get("password"))
        http_attempts.append(credential)
        if credential == HTTP_LOGIN:
            return {"minertype": "Antminer S21 Hydro", "hostname": "s21-hydro",
                    "macaddr": "00:00:00:00:00:01", "system_filesystem_version": "stock",
                    "system_kernel_version": "Linux 3.14 xilinx"}
        return None

    async def shell(ip, user, password, command, timeout):
        if (user, password) == SSH_LOGIN:
            return "FW=stock\nARCH=armv7l\nSOC=zynq\n"
        return None

    async def no_api(*args, **kwargs):
        return None

    monkeypatch.setattr(detector, "check_port", ports)
    monkeypatch.setattr(detector, "http_get_json", web)
    monkeypatch.setattr(detector, "ssh_command", shell)
    monkeypatch.setattr(stock_antminer, "http_get_json", web)
    monkeypatch.setattr(stock_antminer, "get_version", no_api)
    miner = asyncio.run(detector.detect_firmware(Miner(ip="192.0.2.1"), password=HTTP_LOGIN[1]))
    assert miner.credentials == SSH_LOGIN
    assert miner.ssh_credentials == SSH_LOGIN
    assert miner.http_credentials == HTTP_LOGIN
    asyncio.run(stock_antminer.StockAntminerBackend().get_info(miner))
    assert miner.hostname == "s21-hydro"
    assert miner.model == "Antminer S21 Hydro"
    assert http_attempts == [HTTP_LOGIN, HTTP_LOGIN]


@pytest.mark.parametrize("http_status", [200, 401])
def test_stock_reboot_uses_each_authenticated_transport_without_crossing_passwords(monkeypatch, http_status):
    attempts = []

    async def web(url, **options):
        attempts.append(("http", options["username"], options["password"]))
        class Response:
            status_code = http_status
        return Response()

    async def shell(ip, user, password, command, timeout):
        attempts.append(("ssh", user, password))
        return None  # A reboot may drop SSH; the existing result is issuance only.

    monkeypatch.setattr(stock_antminer, "http_get", web)
    monkeypatch.setattr(stock_antminer, "ssh_command", shell)
    miner = Miner(ip="192.0.2.1", firmware=FirmwareType.STOCK_BITMAIN,
                  ports_open=[80, 22], credentials=("root", "legacy-test-password"),
                  http_credentials=HTTP_LOGIN, ssh_credentials=SSH_LOGIN)
    assert asyncio.run(stock_antminer.StockAntminerBackend().reboot(miner))
    assert attempts[0] == ("http", *HTTP_LOGIN)
    assert attempts[1:] == ([] if http_status == 200 else [("ssh", *SSH_LOGIN)])


def test_rejected_http_password_is_not_replaced_by_working_ssh_password(monkeypatch):
    attempts = []

    async def rejected(url, **options):
        attempts.append((options["username"], options["password"]))
        return None

    async def no_api(*args):
        return None

    monkeypatch.setattr(stock_antminer, "http_get_json", rejected)
    monkeypatch.setattr(stock_antminer, "get_version", no_api)
    bad_http = ("root", "outdated-web-test-password")
    miner = Miner(ip="192.0.2.1", credentials=SSH_LOGIN,
                  http_credentials=bad_http, ssh_credentials=SSH_LOGIN)
    asyncio.run(stock_antminer.StockAntminerBackend().get_info(miner))
    assert attempts == [bad_http]
    assert not miner.hostname
    assert miner.http_credentials == bad_http


def test_rejected_ssh_probe_does_not_replace_an_authenticated_http_tuple(monkeypatch):
    async def rejected(*args, **kwargs):
        return None

    monkeypatch.setattr(detector, "ssh_command", rejected)
    miner = Miner(ip="192.0.2.1", credentials=HTTP_LOGIN, http_credentials=HTTP_LOGIN)
    asyncio.run(detector._detect_via_ssh(miner))
    assert miner.http_credentials == HTTP_LOGIN
    assert miner.credentials == HTTP_LOGIN
    assert miner.ssh_credentials is None


def test_stock_ssh_logs_prefer_authenticated_ssh_tuple_over_legacy_http(monkeypatch):
    attempts = []

    async def shell(ip, user, password, command):
        attempts.append((user, password))
        return "held log shape"

    monkeypatch.setattr(stock_antminer, "ssh_command", shell)
    miner = Miner(ip="192.0.2.1", ports_open=[22], credentials=HTTP_LOGIN,
                  ssh_credentials=SSH_LOGIN)
    assert asyncio.run(stock_antminer.StockAntminerBackend().get_logs(miner)) == "held log shape"
    assert attempts == [SSH_LOGIN]


def test_legacy_http_only_miner_still_works_and_records_successful_transport(monkeypatch):
    async def web(url, **options):
        assert (options["username"], options["password"]) == HTTP_LOGIN
        return {"minertype": "Antminer S21 Hydro", "hostname": "legacy-object"}

    async def no_api(*args):
        return None

    monkeypatch.setattr(stock_antminer, "http_get_json", web)
    monkeypatch.setattr(stock_antminer, "get_version", no_api)
    miner = Miner(ip="192.0.2.1", credentials=HTTP_LOGIN)
    asyncio.run(stock_antminer.StockAntminerBackend().get_info(miner))
    assert miner.http_credentials == HTTP_LOGIN
    assert miner.credentials == HTTP_LOGIN
    assert miner.ssh_credentials is None


def test_transport_secrets_are_absent_from_repr_public_formats_and_logs(caplog):
    secrets = [HTTP_LOGIN[1], "operator-ssh-test-password", "operator-owner-test-password", "session-test-token"]
    ssh_login = ("miner", secrets[1])
    miner = Miner(ip="192.0.2.1", credentials=ssh_login, http_credentials=HTTP_LOGIN,
                  ssh_credentials=ssh_login, owner_password=secrets[2], session_token=secrets[3])
    output = io.StringIO()
    format_miners_table([miner], console=Console(file=output, force_terminal=False))
    with caplog.at_level(logging.INFO):
        logging.getLogger("test.stock-transport").info("Miner snapshot: %r", miner)
    public = "\n".join([repr(miner), json.dumps(miner.to_dict()), format_miners_json([miner]),
                        format_miners_csv([miner]), format_detect_csv([miner]),
                        output.getvalue(), caplog.text])
    for secret in secrets:
        assert secret not in public
    assert "http_credentials" not in miner.to_dict()
    assert "ssh_credentials" not in miner.to_dict()
