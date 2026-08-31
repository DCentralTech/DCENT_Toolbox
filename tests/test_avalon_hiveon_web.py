"""Offline contract tests for the HiveON-derived Avalon web transports."""

from __future__ import annotations

import asyncio
from urllib.parse import parse_qs

import httpx
import pytest

from dcent_toolbox.backends import avalon
from dcent_toolbox.backends.avalon import AvalonBackend, OP_SUCCESS
from dcent_toolbox.backends.avalon_web import (
    AvalonWebResult,
    LUCI_API_ALLOW,
    RAW_REBOOT,
    build_direct_pool_form,
    build_luci_led_fields,
    build_luci_pool_fields,
    direct_work_mode,
    luci_work_mode,
    parse_luci_config,
    probe_luci,
    set_direct_pools,
    set_luci_led,
    set_luci_pools,
)
from dcent_toolbox.core.miner import (
    FirmwareType,
    Miner,
    MinerMake,
    PoolConfig,
)


def _pools() -> list[PoolConfig]:
    return [
        PoolConfig("stratum+tcp://one:3333", "worker.one", "x"),
        PoolConfig("stratum+tcp://two:4444", "worker.two", "y"),
    ]


def _miner(management: str) -> Miner:
    miner = Miner(
        ip="192.0.2.20",
        make=MinerMake.CANAAN,
        firmware=FirmwareType.STOCK_CANAAN,
        ports_open=[80, 4028],
        credentials=("operator", "secret"),
    )
    miner.avalon_management_backend = management
    return miner


def test_direct_form_has_three_slots_credentials_and_optional_mode():
    fields = build_direct_pool_form(_pools(), ("operator", "secret"), 1)

    assert fields == {
        "pool1": "stratum+tcp://one:3333",
        "worker1": "worker.one",
        "passwd1": "x",
        "pool2": "stratum+tcp://two:4444",
        "worker2": "worker.two",
        "passwd2": "y",
        "pool3": "",
        "worker3": "",
        "passwd3": "",
        "mode": "1",
        "username": "operator",
        "passwd": "secret",
    }


def test_direct_and_luci_work_mode_domains_are_exact():
    assert direct_work_mode(0) == "0"
    assert direct_work_mode(-1) is None
    assert luci_work_mode(0) == "balance"
    assert luci_work_mode(1) == "high"
    assert luci_work_mode(254) == "low"
    assert luci_work_mode(-1) is None
    with pytest.raises(ValueError):
        direct_work_mode(254)
    with pytest.raises(ValueError):
        luci_work_mode(2)


def test_direct_set_pools_posts_urlencoded_without_content_type_then_raw_reboot():
    requests: list[httpx.Request] = []
    reboot_calls: list[tuple[str, int, float]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, request=request)

    async def reboot(host: str, *, port: int, timeout: float) -> bool:
        reboot_calls.append((host, port, timeout))
        return True

    async def run() -> AvalonWebResult:
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await set_direct_pools(
                "192.0.2.20",
                _pools(),
                credentials=("operator", "secret"),
                work_mode=0,
                client=client,
                reboot=reboot,
            )

    outcome = asyncio.run(run())
    assert outcome.ok is True
    assert reboot_calls == [("192.0.2.20", 4028, 10.0)]
    assert len(requests) == 1
    request = requests[0]
    assert request.method == "POST"
    assert request.url.path == "/cgconf.cgi"
    assert "content-type" not in request.headers
    body = parse_qs(request.content.decode(), keep_blank_values=True)
    assert body["pool1"] == ["stratum+tcp://one:3333"]
    assert body["pool3"] == [""]
    assert body["mode"] == ["0"]
    assert body["username"] == ["operator"]
    assert body["passwd"] == ["secret"]


def test_raw_reboot_constant_is_exact_17_bytes_without_newline_or_nul():
    assert RAW_REBOOT == b"ascset|0,reboot,0"
    assert len(RAW_REBOOT) == 17
    assert not RAW_REBOOT.endswith((b"\n", b"\x00"))


def test_luci_config_preserves_unrelated_fields_and_posts_exact_acl():
    current = parse_luci_config(
        """
        <input name="cbid.cgminer.default.ntp_enable" value="1">
        <input name="cbid.cgminer.default.voltage_level_offset" value="-2">
        <input name="cbid.cgminer.default.fan" value="15">
        <input name="cbid.cgminer.default.more_options" value="--foo">
        <input name="cbid.cgminer.default.power_mode" value="balance">
        """
    )
    fields = build_luci_pool_fields(_pools(), current, 254)

    assert fields["cbid.cgminer.default.ntp_enable"] == "1"
    assert fields["cbid.cgminer.default.voltage_level_offset"] == "-2"
    assert fields["cbid.cgminer.default.fan"] == "15"
    assert fields["cbid.cgminer.default.more_options"] == "--foo"
    assert fields["cbid.cgminer.default.power_mode"] == "low"
    assert fields["cbid.cgminer.default.api_allow"] == LUCI_API_ALLOW
    assert fields["cbid.cgminer.default.pool3url"] == ""


def test_luci_apply_sequence_login_apply_poll_restart_reboot():
    calls: list[tuple[str, str]] = []
    statuses = iter((b"working", b"finish"))

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.method, request.url.path))
        path = request.url.path
        if path == "/cgi-bin/luci/" and request.method == "POST":
            assert b"luci_username=operator" in request.content
            assert b"luci_password=secret" in request.content
            return httpx.Response(200, request=request)
        if path == "/cgi-bin/luci/admin/status/cgminer":
            if request.method == "GET":
                html = '<input name="cbid.cgminer.default.power_mode" value="balance">'
                return httpx.Response(200, text=html, request=request)
            assert request.headers["content-type"].startswith("multipart/form-data; boundary=")
            assert b"cbid.cgminer.default.pool1url" in request.content
            assert LUCI_API_ALLOW.encode() in request.content
            return httpx.Response(200, request=request)
        if path.endswith("/admin/status/cgminerstatus/ctrl/restart"):
            return httpx.Response(200, request=request)
        if path.endswith("/servicectl/status"):
            return httpx.Response(200, content=next(statuses), request=request)
        if path.endswith("/admin/system/reboot"):
            assert b"reboot=1" in request.content
            return httpx.Response(200, request=request)
        raise AssertionError(f"unexpected request: {request.method} {path}")

    async def run() -> AvalonWebResult:
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await set_luci_pools(
                "192.0.2.20",
                _pools(),
                credentials=("operator", "secret"),
                work_mode=1,
                client=client,
            )

    outcome = asyncio.run(run())
    assert outcome.ok is True
    assert outcome.warnings == ()
    assert calls == [
        ("POST", "/cgi-bin/luci/"),
        ("GET", "/cgi-bin/luci/admin/status/cgminer"),
        ("POST", "/cgi-bin/luci/admin/status/cgminer"),
        ("GET", "/cgi-bin/luci/admin/status/cgminerstatus/ctrl/restart"),
        ("GET", "/cgi-bin/luci/servicectl/status"),
        ("GET", "/cgi-bin/luci/servicectl/status"),
        ("GET", "/cgi-bin/luci/admin/status/cgminerstatus/ctrl/restart"),
        ("POST", "/cgi-bin/luci/admin/system/reboot"),
    ]


def test_luci_final_reboot_errors_are_warnings_not_false_terminal_failure():
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/cgi-bin/luci/admin/status/cgminer" and request.method == "GET":
            return httpx.Response(200, text="", request=request)
        if path.endswith("/servicectl/status"):
            return httpx.Response(200, content=b"finish", request=request)
        if path.endswith("/ctrl/restart") or path.endswith("/system/reboot"):
            return httpx.Response(503, request=request)
        return httpx.Response(200, request=request)

    async def run() -> AvalonWebResult:
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await set_luci_pools("192.0.2.20", _pools(), client=client)

    outcome = asyncio.run(run())
    assert outcome.ok is True
    assert len(outcome.warnings) == 3


def test_luci_probe_rejects_rfc1918_public_address_page():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            text="Avalon: Rejected request from RFC1918 IP to public server address ",
            request=request,
        )

    async def run() -> bool:
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await probe_luci("192.0.2.20", client=client)

    assert asyncio.run(run()) is False


def test_luci_led_has_twenty_exact_indicator_values_and_recovered_path():
    fields = build_luci_led_fields(True)
    assert fields["cbi.submit"] == "1"
    assert [key for key in fields if key.endswith("._indicator")] == [
        f"cbid.table.{index}._indicator" for index in range(20)
    ]
    assert set(fields.values()) == {"1", "LED ON"}

    paths: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        paths.append(request.url.path)
        return httpx.Response(200, request=request)

    async def run() -> AvalonWebResult:
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await set_luci_led("192.0.2.20", True, client=client)

    assert asyncio.run(run()).ok is True
    assert paths == [
        "/cgi-bin/luci/",
        "/cgi-bin/luci//admin/status/cgminerstatus",
    ]


def test_backend_routes_direct_and_luci_profiles_without_guessing(monkeypatch):
    calls: list[str] = []

    async def direct(*args, **kwargs):
        calls.append("direct")
        return AvalonWebResult(True, True, "direct ok")

    async def luci(*args, **kwargs):
        calls.append("luci")
        return AvalonWebResult(True, True, "luci ok")

    monkeypatch.setattr(avalon, "set_direct_pools", direct)
    monkeypatch.setattr(avalon, "set_luci_pools", luci)

    backend = AvalonBackend()
    direct_result = asyncio.run(backend.set_pools_op(_miner("direct"), _pools()))
    luci_result = asyncio.run(backend.set_pools_op(_miner("luci"), _pools()))

    assert direct_result.status == OP_SUCCESS
    assert luci_result.status == OP_SUCCESS
    assert calls == ["direct", "luci"]
