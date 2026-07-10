# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Offline tests for the SNMP rack-PDU driver (``dcent pdu`` vendor: snmp).

Everything here is offline. The driver's ONLY pysnmp-touching seam is
``SnmpPduDriver._snmp_get`` / ``._snmp_set`` (async). Tests monkeypatch
those two coroutines with fakes, so:

* no UDP socket is ever opened,
* no live PDU is contacted,
* **pysnmp does not need to be installed** for the suite to run.

Coverage:
* OID construction against the APDU MIB (enterprise 23273):
  ``masterOutputStatus.<n>`` / ``masterOutputCurrect.<n>`` /
  ``masterOutputEnergy.<n>`` all under ``1.3.6.1.4.1.23273.3.1.1``.
* ``status`` parse — power state from ``"ON"``/``"OFF"`` + surfaced
  current + energy.
* ``on`` / ``off`` / ``cycle`` write the OctetString ``ON``/``OFF`` to the
  status OID via the write community.
* SET with NO write community → fail-closed ``auth-denied`` (no SNMP sent).
* Community strings (read + write) are redacted everywhere: config view,
  request_shape, and CLI ``pdu list``.
* Dry-run (CLI) never touches the driver.
* The optional-import guard: a real get/set without pysnmp raises the clear
  ``dcent-toolbox[snmp]`` hint, which the ops surface as a fail-closed error
  — while the whole ``core.pdu`` module still imports without pysnmp.
* Fail-closed transport error → ``unreachable`` (never assumed on/off).
"""

from __future__ import annotations

import argparse
import asyncio
import json

import pytest

from dcent_toolbox.core import pdu as pdu_core
from dcent_toolbox.core.pdu import (
    PDU_STATUS_AUTH_DENIED,
    PDU_STATUS_ERROR,
    PDU_STATUS_SUCCESS,
    PDU_STATUS_UNREACHABLE,
    POWER_OFF,
    POWER_ON,
    POWER_UNKNOWN,
    SNMP_APDU_BASE_OID,
    PduConfig,
    PysnmpNotInstalledError,
    SnmpPduDriver,
    SnmpTransportError,
    get_driver,
    redact,
)
from dcent_toolbox.cli.commands import pdu as pdu_cli


# ===========================================================================
# Helpers
# ===========================================================================


def _cfg(**over) -> PduConfig:
    base = dict(
        name="rack-snmp-1",
        vendor="snmp",
        host="192.168.1.59",
        outlet="3",
        community="public",
        write_community="private",
    )
    base.update(over)
    return PduConfig(**base)


class _FakeSnmp:
    """Record get/set calls; return scripted values / raise scripted errors."""

    def __init__(self, *, values=None, get_raises=None, set_raises=None):
        # values: dict oid -> str
        self.values = values or {}
        self.get_raises = get_raises
        self.set_raises = set_raises
        self.gets: list[str] = []
        self.sets: list[tuple[str, str]] = []

    async def get(self, oid: str) -> str:
        self.gets.append(oid)
        if self.get_raises is not None:
            raise self.get_raises
        if oid not in self.values:
            raise SnmpTransportError(f"noSuchName {oid}")
        return self.values[oid]

    async def set(self, oid: str, value: str) -> None:
        self.sets.append((oid, value))
        if self.set_raises is not None:
            raise self.set_raises


def _wire(driver: SnmpPduDriver, fake: _FakeSnmp) -> None:
    driver._snmp_get = fake.get  # type: ignore[assignment]
    driver._snmp_set = fake.set  # type: ignore[assignment]


def _run(coro):
    return asyncio.run(coro)


# ===========================================================================
# Factory + OID construction
# ===========================================================================


def test_snmp_vendor_registered_in_factory():
    drv = get_driver(_cfg())
    assert isinstance(drv, SnmpPduDriver)
    assert "snmp" in pdu_core.PDU_VENDORS
    # aliases resolve to the same driver
    assert isinstance(get_driver(_cfg(vendor="apdu")), SnmpPduDriver)
    assert isinstance(get_driver(_cfg(vendor="rack-pdu")), SnmpPduDriver)


def test_oids_key_on_apdu_subtree_and_outlet_index():
    drv = SnmpPduDriver(_cfg(outlet="3"))
    assert drv._status_oid() == f"{SNMP_APDU_BASE_OID}.6.3.0"
    assert drv._current_oid() == f"{SNMP_APDU_BASE_OID}.7.3.0"
    assert drv._energy_oid() == f"{SNMP_APDU_BASE_OID}.10.3.0"
    assert SNMP_APDU_BASE_OID == "1.3.6.1.4.1.23273.3.1.1"


def test_outlet_default_and_zero_map_to_one():
    # global PduConfig default outlet is "0"; SNMP outlets are 1-based.
    assert SnmpPduDriver(_cfg(outlet="0"))._status_oid() == f"{SNMP_APDU_BASE_OID}.6.1.0"
    assert SnmpPduDriver(_cfg(outlet=""))._status_oid() == f"{SNMP_APDU_BASE_OID}.6.1.0"


# ===========================================================================
# status — parse power + surface current/energy
# ===========================================================================


def test_status_parses_on_and_surfaces_current_energy():
    drv = SnmpPduDriver(_cfg(outlet="2"))
    fake = _FakeSnmp(
        values={
            f"{SNMP_APDU_BASE_OID}.6.2.0": "ON",
            f"{SNMP_APDU_BASE_OID}.7.2.0": "1.4",
            f"{SNMP_APDU_BASE_OID}.10.2.0": "37",
        }
    )
    _wire(drv, fake)
    res = _run(drv.status(None))
    assert res.status == PDU_STATUS_SUCCESS
    assert res.power_state == POWER_ON
    assert res.request_shape["current_a"] == "1.4"
    assert res.request_shape["energy_kwh"] == "37"
    assert "current=1.4A" in res.detail
    assert "energy=37kWh" in res.detail
    # status read is a GET on the status OID first
    assert fake.gets[0] == f"{SNMP_APDU_BASE_OID}.6.2.0"


def test_status_off_and_metrics_best_effort_when_absent():
    drv = SnmpPduDriver(_cfg(outlet="5"))
    # only status populated; current/energy raise noSuchName → omitted
    fake = _FakeSnmp(values={f"{SNMP_APDU_BASE_OID}.6.5.0": "OFF"})
    _wire(drv, fake)
    res = _run(drv.status(None))
    assert res.status == PDU_STATUS_SUCCESS
    assert res.power_state == POWER_OFF
    assert "current_a" not in res.request_shape
    assert "energy_kwh" not in res.request_shape


def test_status_unknown_raw_value_maps_to_unknown():
    drv = SnmpPduDriver(_cfg(outlet="1"))
    fake = _FakeSnmp(values={f"{SNMP_APDU_BASE_OID}.6.1.0": "weird"})
    _wire(drv, fake)
    res = _run(drv.status(None))
    assert res.status == PDU_STATUS_SUCCESS
    assert res.power_state == POWER_UNKNOWN


# ===========================================================================
# on / off / cycle — SET the OctetString to the status OID
# ===========================================================================


def test_off_sets_off_octetstring_to_status_oid():
    drv = SnmpPduDriver(_cfg(outlet="4"))
    fake = _FakeSnmp()
    _wire(drv, fake)
    res = _run(drv.off(None))
    assert res.status == PDU_STATUS_SUCCESS
    assert res.power_state == POWER_OFF
    assert fake.sets == [(f"{SNMP_APDU_BASE_OID}.6.4.0", "OFF")]


def test_on_sets_on_octetstring():
    drv = SnmpPduDriver(_cfg(outlet="4"))
    fake = _FakeSnmp()
    _wire(drv, fake)
    res = _run(drv.on(None))
    assert res.status == PDU_STATUS_SUCCESS
    assert res.power_state == POWER_ON
    assert fake.sets == [(f"{SNMP_APDU_BASE_OID}.6.4.0", "ON")]


def test_cycle_sets_off_then_on():
    drv = SnmpPduDriver(_cfg(outlet="7"))
    fake = _FakeSnmp()
    _wire(drv, fake)
    res = _run(drv.cycle(None))
    assert res.status == PDU_STATUS_SUCCESS
    oid = f"{SNMP_APDU_BASE_OID}.6.7.0"
    assert fake.sets == [(oid, "OFF"), (oid, "ON")]
    # cycle does not claim a verified read-back
    assert res.power_state == POWER_UNKNOWN


# ===========================================================================
# SET without a write community → fail-closed auth-denied
# ===========================================================================


@pytest.mark.parametrize("op", ["off", "on", "cycle"])
def test_set_without_write_community_fails_closed(op):
    drv = SnmpPduDriver(_cfg(write_community=None))
    fake = _FakeSnmp()
    _wire(drv, fake)
    res = _run(getattr(drv, op)(None))
    assert res.status == PDU_STATUS_AUTH_DENIED
    assert not res.success
    # NO SNMP SET was ever emitted
    assert fake.sets == []
    assert "write community" in res.detail.lower()


def test_status_still_works_without_write_community():
    # reads only need the public community
    drv = SnmpPduDriver(_cfg(write_community=None, outlet="1"))
    fake = _FakeSnmp(values={f"{SNMP_APDU_BASE_OID}.6.1.0": "ON"})
    _wire(drv, fake)
    res = _run(drv.status(None))
    assert res.status == PDU_STATUS_SUCCESS
    assert res.power_state == POWER_ON


# ===========================================================================
# Community redaction
# ===========================================================================


def test_communities_redacted_in_request_shape():
    drv = SnmpPduDriver(_cfg(community="publicsecret", write_community="privatesecret"))
    fake = _FakeSnmp(values={drv._status_oid(): "ON"})
    _wire(drv, fake)
    status_res = _run(drv.status(None))
    off_drv = SnmpPduDriver(_cfg(community="publicsecret", write_community="privatesecret"))
    _wire(off_drv, _FakeSnmp())
    off_res = _run(off_drv.off(None))

    # raw secrets never appear in the shapes
    blob = json.dumps(status_res.request_shape) + json.dumps(off_res.request_shape)
    assert "publicsecret" not in blob
    assert "privatesecret" not in blob
    # they ARE present in redacted form
    assert status_res.request_shape["community"] == redact("publicsecret")
    assert off_res.request_shape["community"] == redact("privatesecret")


def test_communities_redacted_in_config_view():
    cfg = _cfg(community="publicsecret", write_community="privatesecret")
    view = cfg.to_redacted_dict()
    assert view["community"] == redact("publicsecret")
    assert view["write_community"] == redact("privatesecret")
    assert "publicsecret" not in json.dumps(view)
    assert "privatesecret" not in json.dumps(view)


# ===========================================================================
# Fail-closed transport error → unreachable
# ===========================================================================


def test_transport_error_is_unreachable_not_assumed_state():
    drv = SnmpPduDriver(_cfg())
    fake = _FakeSnmp(get_raises=SnmpTransportError("requestTimedOut"))
    _wire(drv, fake)
    res = _run(drv.status(None))
    assert res.status == PDU_STATUS_UNREACHABLE
    assert res.power_state == POWER_UNKNOWN


def test_set_transport_error_is_unreachable():
    drv = SnmpPduDriver(_cfg())
    fake = _FakeSnmp(set_raises=SnmpTransportError("requestTimedOut"))
    _wire(drv, fake)
    res = _run(drv.off(None))
    assert res.status == PDU_STATUS_UNREACHABLE
    assert res.power_state == POWER_UNKNOWN


# ===========================================================================
# Optional-import guard (pysnmp not installed)
# ===========================================================================


def test_core_pdu_imports_without_pysnmp():
    # The suite runs with pysnmp absent (see module docstring); the fact that
    # this module imported core.pdu at the top already proves the toolbox
    # imports without pysnmp. Constructing the driver must also not need it.
    drv = get_driver(_cfg())
    assert isinstance(drv, SnmpPduDriver)


def test_load_pysnmp_raises_clear_hint_when_missing(monkeypatch):
    # Force the import to fail even if pysnmp happens to be installed.
    import builtins

    real_import = builtins.__import__

    def _no_pysnmp(name, *a, **k):
        if name.startswith("pysnmp"):
            raise ImportError("No module named 'pysnmp'")
        return real_import(name, *a, **k)

    monkeypatch.setattr(builtins, "__import__", _no_pysnmp)
    with pytest.raises(PysnmpNotInstalledError) as ei:
        pdu_core._load_pysnmp()
    assert "dcent-toolbox[snmp]" in str(ei.value)


def test_status_without_pysnmp_returns_error_with_install_hint(monkeypatch):
    # Simulate the real get path with pysnmp missing: _snmp_get raises the
    # PysnmpNotInstalledError → op returns a fail-closed error carrying the hint.
    drv = SnmpPduDriver(_cfg())

    async def _boom(oid):
        raise PysnmpNotInstalledError(pdu_core._PYSNMP_INSTALL_HINT)

    monkeypatch.setattr(drv, "_snmp_get", _boom)
    res = _run(drv.status(None))
    assert res.status == PDU_STATUS_ERROR
    assert "dcent-toolbox[snmp]" in res.detail


def test_off_without_pysnmp_returns_error_with_install_hint(monkeypatch):
    drv = SnmpPduDriver(_cfg())

    async def _boom(oid, value):
        raise PysnmpNotInstalledError(pdu_core._PYSNMP_INSTALL_HINT)

    monkeypatch.setattr(drv, "_snmp_set", _boom)
    res = _run(drv.off(None))
    assert res.status == PDU_STATUS_ERROR
    assert "dcent-toolbox[snmp]" in res.detail


# ===========================================================================
# CLI: dry-run never contacts the driver; list redacts communities
# ===========================================================================


def _load_snmp_configs(tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / ".dcent").mkdir(parents=True)
    (home / ".dcent" / "pdu.yaml").write_text(
        "pdus:\n"
        "  - name: rack-a\n"
        "    vendor: snmp\n"
        "    host: 192.168.1.59\n"
        "    outlet: '3'\n"
        "    community: publicsecret\n"
        "    write_community: privatesecret\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("DCENT_HOME", str(home))


def test_config_load_roundtrips_communities(tmp_path, monkeypatch):
    _load_snmp_configs(tmp_path, monkeypatch)
    configs = pdu_core.load_pdu_configs()
    cfg = configs["rack-a"]
    assert cfg.vendor == "snmp"
    assert cfg.community == "publicsecret"
    assert cfg.write_community == "privatesecret"
    assert cfg.outlet == "3"


def test_cli_off_dry_run_does_not_contact_driver(tmp_path, monkeypatch, capsys):
    _load_snmp_configs(tmp_path, monkeypatch)

    def _boom(_cfg):
        raise AssertionError("get_driver must NOT be called on a dry-run")

    monkeypatch.setattr(pdu_cli, "get_driver", _boom)
    args = argparse.Namespace(
        outlets=["rack-a"], dry_run=True, output_format="json",
        pdu_action="off", yes=False,
    )
    pdu_cli.run_off(args)
    out = json.loads(capsys.readouterr().out)
    row = out["results"][0]
    assert row["pdu_state"] == "dry_run_ready"
    assert row["verification_state"] == "not_attempted"
    assert "CUT AC" in row["detail"]


def test_cli_list_redacts_communities_json(tmp_path, monkeypatch, capsys):
    _load_snmp_configs(tmp_path, monkeypatch)
    args = argparse.Namespace(output_format="json")
    pdu_cli.run_list(args)
    out = capsys.readouterr().out
    assert "publicsecret" not in out
    assert "privatesecret" not in out
    doc = json.loads(out)
    entry = doc["pdus"][0]
    assert entry["community"] == redact("publicsecret")
    assert entry["write_community"] == redact("privatesecret")


def test_cli_list_csv_includes_redacted_community(tmp_path, monkeypatch, capsys):
    _load_snmp_configs(tmp_path, monkeypatch)
    args = argparse.Namespace(output_format="csv")
    pdu_cli.run_list(args)
    out = capsys.readouterr().out
    assert "community" in out.splitlines()[0]
    assert "publicsecret" not in out
    assert "privatesecret" not in out
