"""Offline tests for the AxeOS settings / tuning / onboarding surface added
to :mod:`dcent_toolbox.backends.bitaxe`.

All network is mocked — no socket is ever opened:

* ``PATCH /api/system`` exercises a fake ``httpx.AsyncClient`` (the backend
  issues the PATCH directly through ``httpx`` since the shared transport
  has no PATCH helper).
* The GET-backed reads (``/api/system/asic``, ``/api/system/statistics``,
  ``/wifi/scan``) and the ``identify`` POST go through the
  ``transport.http`` helpers, which we monkeypatch at the module seam
  (``bitaxe_mod.http_get`` / ``bitaxe_mod.http_post``).

Coverage per new endpoint: the request shape (verb + URL + body) and both a
happy path and at least one fail path (rejected / unreachable / auth /
bad-request), plus the structured-result honesty contract (``ok`` only for
``AXE_OK``).
"""

from __future__ import annotations

import asyncio
from typing import Any

import httpx
import pytest

from dcent_toolbox.backends import bitaxe as bitaxe_mod
from dcent_toolbox.backends.bitaxe import (
    ASIC_ENDPOINT,
    AXE_AUTH_REQUIRED,
    AXE_BAD_REQUEST,
    AXE_OK,
    AXE_REJECTED,
    AXE_UNREACHABLE,
    IDENTIFY_ENDPOINT,
    STATISTICS_ENDPOINT,
    SYSTEM_ENDPOINT,
    WIFI_SCAN_ENDPOINT,
    AxeApiResult,
    BitAxeBackend,
)
from dcent_toolbox.core.miner import FirmwareType, Miner, MinerMake


# ---------------------------------------------------------------------------
# Fakes
# ---------------------------------------------------------------------------


class _FakeResponse:
    def __init__(self, status_code: int, *, json_body: Any = None, text: str = "OK"):
        self.status_code = status_code
        self._json_body = json_body
        self.text = text

    def json(self) -> Any:
        if isinstance(self._json_body, Exception):
            raise self._json_body
        if self._json_body is None:
            raise ValueError("no json body")
        return self._json_body


class _FakeClient:
    """Stand-in for ``httpx.AsyncClient`` used as an async context manager.

    Records every PATCH so tests can assert the request shape. NEVER opens a
    socket.
    """

    instances: list["_FakeClient"] = []

    def __init__(self, *, response=None, raises=None, **kwargs):
        self.kwargs = kwargs
        self._response = response
        self._raises = raises
        self.patches: list[dict[str, Any]] = []
        _FakeClient.instances.append(self)

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def patch(self, url, *, json=None, headers=None, **kwargs):
        self.patches.append({"url": url, "json": json, "headers": headers})
        if self._raises is not None:
            raise self._raises
        return self._response


def _install_fake_client(monkeypatch, *, response=None, raises=None):
    _FakeClient.instances.clear()

    def factory(*args, **kwargs):
        return _FakeClient(response=response, raises=raises, **kwargs)

    monkeypatch.setattr(bitaxe_mod.httpx, "AsyncClient", factory)


def _no_auth(monkeypatch):
    """Make ``_auth_headers`` deterministic + offline (no password set)."""

    async def fake_auth(self, miner):
        return {"X-Requested-With": "XMLHttpRequest"}

    monkeypatch.setattr(BitAxeBackend, "_auth_headers", fake_auth)


def _auth_fails(monkeypatch):
    async def fake_auth(self, miner):
        raise RuntimeError("Owner password required for protected BitAxe actions.")

    monkeypatch.setattr(BitAxeBackend, "_auth_headers", fake_auth)


def _fake_get(monkeypatch, *, response):
    calls: list[dict[str, Any]] = []

    async def fake(url, *args, **kwargs):
        calls.append({"url": url, "kwargs": kwargs})
        return response

    monkeypatch.setattr(bitaxe_mod, "http_get", fake)
    return calls


def _fake_post(monkeypatch, *, responses):
    """Queue a list of responses returned in order on successive POSTs."""
    calls: list[dict[str, Any]] = []
    queue = list(responses)

    async def fake(url, *args, **kwargs):
        calls.append({"url": url, "kwargs": kwargs})
        return queue.pop(0) if queue else None

    monkeypatch.setattr(bitaxe_mod, "http_post", fake)
    return calls


def _bitaxe_miner(ip: str = "192.168.1.42") -> Miner:
    return Miner(ip=ip, make=MinerMake.BITAXE, firmware=FirmwareType.BITAXE)


def _run(coro):
    return asyncio.run(coro)


def test_get_status_reads_hashrate_as_ghs_not_mhs(monkeypatch):
    """Regression: AxeOS ``hashRate`` is GH/s on the wire (ESP-Miner
    http_server.c current_hashrate, rendered "Gh/s"). The old ``/1000``
    treated it as MH/s and under-reported by 1000x. A real ~1.2 TH/s Gamma
    reports hashRate=1200.0 and must be stored as 1200.0 GH/s, not 1.2."""
    async def fake_info(url, *args, **kwargs):
        return {
            "hashRate": 1200.0,          # GH/s (a ~1.2 TH/s Bitaxe Gamma)
            "sharesAccepted": 42,
            "sharesRejected": 1,
            "temp": 55.0,
            "power": 15.0,
            "uptimeSeconds": 3600,
        }

    monkeypatch.setattr(bitaxe_mod, "http_get_json", fake_info)
    status = _run(BitAxeBackend().get_status(_bitaxe_miner()))
    assert status.hashrate_ghs == 1200.0
    assert status.accepted == 42


# ---------------------------------------------------------------------------
# Structured-result contract
# ---------------------------------------------------------------------------


def test_axe_api_result_ok_only_for_axe_ok():
    assert AxeApiResult(AXE_OK, "x").ok is True
    assert bool(AxeApiResult(AXE_OK, "x")) is True
    for bad in (AXE_REJECTED, AXE_UNREACHABLE, AXE_AUTH_REQUIRED, AXE_BAD_REQUEST):
        res = AxeApiResult(bad, "x")
        assert res.ok is False
        assert bool(res) is False


def test_axe_api_result_to_dict_shape():
    res = AxeApiResult(AXE_OK, "done", endpoint=SYSTEM_ENDPOINT, http_status=200, data={"a": 1})
    d = res.to_dict()
    assert d["status"] == AXE_OK
    assert d["ok"] is True
    assert d["endpoint"] == SYSTEM_ENDPOINT
    assert d["http_status"] == 200
    assert d["data"] == {"a": 1}


def test_backend_advertises_new_capabilities():
    from dcent_toolbox.backends import get_backend_metadata

    meta = get_backend_metadata(FirmwareType.BITAXE)
    for cap in ("settings-patch", "asic-options", "statistics", "identify", "wifi-scan"):
        assert cap in meta.capabilities


# ---------------------------------------------------------------------------
# PATCH /api/system
# ---------------------------------------------------------------------------


def test_patch_system_happy_path_request_shape(monkeypatch):
    _no_auth(monkeypatch)
    _install_fake_client(monkeypatch, response=_FakeResponse(200))

    settings = {"frequency": 525, "coreVoltage": 1200, "autofanspeed": False, "fanspeed": 80}
    res = _run(BitAxeBackend().patch_system(_bitaxe_miner(), settings))

    assert res.status == AXE_OK
    assert res.ok is True
    assert "reboot required" in res.message
    # Exactly one PATCH, to /api/system, JSON body preserved with native types.
    assert len(_FakeClient.instances) == 1
    patch = _FakeClient.instances[0].patches[0]
    assert patch["url"] == f"http://192.168.1.42{SYSTEM_ENDPOINT}"
    assert patch["json"] == settings
    assert patch["json"]["autofanspeed"] is False
    assert patch["headers"]["Content-Type"] == "application/json"


def test_patch_system_204_is_ok(monkeypatch):
    _no_auth(monkeypatch)
    _install_fake_client(monkeypatch, response=_FakeResponse(204))
    res = _run(BitAxeBackend().patch_system(_bitaxe_miner(), {"frequency": 500}))
    assert res.status == AXE_OK
    assert res.http_status == 204


def test_patch_system_empty_settings_is_bad_request(monkeypatch):
    _no_auth(monkeypatch)
    _install_fake_client(monkeypatch, response=_FakeResponse(200))
    res = _run(BitAxeBackend().patch_system(_bitaxe_miner(), {}))
    assert res.status == AXE_BAD_REQUEST
    # No PATCH happened.
    assert all(not c.patches for c in _FakeClient.instances)


def test_patch_system_unknown_key_is_bad_request_no_contact(monkeypatch):
    _no_auth(monkeypatch)
    _install_fake_client(monkeypatch, response=_FakeResponse(200))
    res = _run(BitAxeBackend().patch_system(_bitaxe_miner(), {"frequency": 525, "bogusKey": 1}))
    assert res.status == AXE_BAD_REQUEST
    assert "bogusKey" in res.message
    # Local validation refused before any network contact.
    assert all(not c.patches for c in _FakeClient.instances)


def test_patch_system_non_2xx_is_rejected(monkeypatch):
    _no_auth(monkeypatch)
    _install_fake_client(monkeypatch, response=_FakeResponse(400, text="bad freq"))
    res = _run(BitAxeBackend().patch_system(_bitaxe_miner(), {"frequency": 9999}))
    assert res.status == AXE_REJECTED
    assert res.http_status == 400
    assert "400" in res.message


def test_patch_system_transport_error_is_unreachable(monkeypatch):
    _no_auth(monkeypatch)
    _install_fake_client(monkeypatch, raises=httpx.ConnectError("refused"))
    res = _run(BitAxeBackend().patch_system(_bitaxe_miner(), {"frequency": 525}))
    assert res.status == AXE_UNREACHABLE


def test_patch_system_auth_failure_is_auth_required(monkeypatch):
    _auth_fails(monkeypatch)
    _install_fake_client(monkeypatch, response=_FakeResponse(200))
    res = _run(BitAxeBackend().patch_system(_bitaxe_miner(), {"frequency": 525}))
    assert res.status == AXE_AUTH_REQUIRED
    assert "password" in res.message.lower()
    # No PATCH happened.
    assert all(not c.patches for c in _FakeClient.instances)


# ---------------------------------------------------------------------------
# GET /api/system/asic
# ---------------------------------------------------------------------------


def test_get_asic_options_happy_path(monkeypatch):
    _no_auth(monkeypatch)
    body = {"ASICModel": "BM1366", "frequencyOptions": [400, 485, 525], "coreVoltageOptions": [1100, 1200]}
    calls = _fake_get(monkeypatch, response=_FakeResponse(200, json_body=body))

    res = _run(BitAxeBackend().get_asic_options(_bitaxe_miner()))
    assert res.status == AXE_OK
    assert res.data == body
    assert res.endpoint == ASIC_ENDPOINT
    assert calls[0]["url"] == f"http://192.168.1.42{ASIC_ENDPOINT}"


def test_get_asic_options_non_200_is_rejected(monkeypatch):
    _no_auth(monkeypatch)
    _fake_get(monkeypatch, response=_FakeResponse(500))
    res = _run(BitAxeBackend().get_asic_options(_bitaxe_miner()))
    assert res.status == AXE_REJECTED
    assert res.http_status == 500


def test_get_asic_options_no_response_is_unreachable(monkeypatch):
    _no_auth(monkeypatch)
    _fake_get(monkeypatch, response=None)
    res = _run(BitAxeBackend().get_asic_options(_bitaxe_miner()))
    assert res.status == AXE_UNREACHABLE


def test_get_asic_options_bad_json_is_rejected(monkeypatch):
    _no_auth(monkeypatch)
    _fake_get(monkeypatch, response=_FakeResponse(200, json_body=ValueError("nope")))
    res = _run(BitAxeBackend().get_asic_options(_bitaxe_miner()))
    assert res.status == AXE_REJECTED
    assert "JSON" in res.message


# ---------------------------------------------------------------------------
# GET /api/system/statistics
# ---------------------------------------------------------------------------


def test_get_statistics_happy_path(monkeypatch):
    _no_auth(monkeypatch)
    body = {"labels": ["hashrate", "temp"], "statistics": [[1, 2], [60, 61]]}
    calls = _fake_get(monkeypatch, response=_FakeResponse(200, json_body=body))

    res = _run(BitAxeBackend().get_statistics(_bitaxe_miner()))
    assert res.status == AXE_OK
    assert res.data == body
    assert calls[0]["url"] == f"http://192.168.1.42{STATISTICS_ENDPOINT}"


def test_get_statistics_unreachable(monkeypatch):
    _no_auth(monkeypatch)
    _fake_get(monkeypatch, response=None)
    res = _run(BitAxeBackend().get_statistics(_bitaxe_miner()))
    assert res.status == AXE_UNREACHABLE
    assert res.endpoint == STATISTICS_ENDPOINT


# ---------------------------------------------------------------------------
# POST/GET /api/system/identify
# ---------------------------------------------------------------------------


def test_identify_post_happy_path(monkeypatch):
    _no_auth(monkeypatch)
    calls = _fake_post(monkeypatch, responses=[_FakeResponse(200)])
    res = _run(BitAxeBackend().identify(_bitaxe_miner()))
    assert res.status == AXE_OK
    assert calls[0]["url"] == f"http://192.168.1.42{IDENTIFY_ENDPOINT}"
    # Only the POST was needed (no GET fallback).
    assert len(calls) == 1


def test_identify_falls_back_to_get_on_405(monkeypatch):
    _no_auth(monkeypatch)
    post_calls = _fake_post(monkeypatch, responses=[_FakeResponse(405)])
    get_calls = _fake_get(monkeypatch, response=_FakeResponse(200))
    res = _run(BitAxeBackend().identify(_bitaxe_miner()))
    assert res.status == AXE_OK
    assert len(post_calls) == 1  # POST tried first
    assert len(get_calls) == 1   # then GET fallback
    assert get_calls[0]["url"] == f"http://192.168.1.42{IDENTIFY_ENDPOINT}"


def test_identify_no_response_is_unreachable(monkeypatch):
    _no_auth(monkeypatch)
    _fake_post(monkeypatch, responses=[None])
    res = _run(BitAxeBackend().identify(_bitaxe_miner()))
    assert res.status == AXE_UNREACHABLE


def test_identify_rejected(monkeypatch):
    _no_auth(monkeypatch)
    _fake_post(monkeypatch, responses=[_FakeResponse(500)])
    res = _run(BitAxeBackend().identify(_bitaxe_miner()))
    assert res.status == AXE_REJECTED
    assert res.http_status == 500


def test_identify_auth_required(monkeypatch):
    _auth_fails(monkeypatch)
    res = _run(BitAxeBackend().identify(_bitaxe_miner()))
    assert res.status == AXE_AUTH_REQUIRED


# ---------------------------------------------------------------------------
# GET /wifi/scan
# ---------------------------------------------------------------------------


def test_wifi_scan_happy_path(monkeypatch):
    _no_auth(monkeypatch)
    body = [{"ssid": "home", "rssi": -52, "authmode": 3}, {"ssid": "guest", "rssi": -70, "authmode": 0}]
    calls = _fake_get(monkeypatch, response=_FakeResponse(200, json_body=body))

    res = _run(BitAxeBackend().wifi_scan(_bitaxe_miner()))
    assert res.status == AXE_OK
    assert res.data == body
    assert calls[0]["url"] == f"http://192.168.1.42{WIFI_SCAN_ENDPOINT}"


def test_wifi_scan_rejected(monkeypatch):
    _no_auth(monkeypatch)
    _fake_get(monkeypatch, response=_FakeResponse(404))
    res = _run(BitAxeBackend().wifi_scan(_bitaxe_miner()))
    assert res.status == AXE_REJECTED
    assert res.http_status == 404


def test_wifi_scan_auth_required(monkeypatch):
    _auth_fails(monkeypatch)
    res = _run(BitAxeBackend().wifi_scan(_bitaxe_miner()))
    assert res.status == AXE_AUTH_REQUIRED
    assert res.endpoint == WIFI_SCAN_ENDPOINT


# ---------------------------------------------------------------------------
# Existing surface stays intact (smoke)
# ---------------------------------------------------------------------------


def test_existing_methods_still_present():
    backend = BitAxeBackend()
    for name in (
        "get_info", "get_status", "get_pools", "set_pools", "reboot",
        "get_config", "set_config", "update_firmware_ota", "update_web_ui_ota",
        "get_full_config", "restore_config",
    ):
        assert hasattr(backend, name), name
