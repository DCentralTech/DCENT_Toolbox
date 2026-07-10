"""Tests for the asic-rs (``pyasic_rs``) integration.

Rewritten 2026-05-28 alongside the integration rewrite. The previous suite
targeted the obsolete *guessed* API (module names ``asic_rs``/``asic_rs_py``,
sync ``scan``/``get_info``/``set_pools`` probed via ``hasattr``, and the removed
``_coerce_to_miner``/``_get_attr``/``_call_maybe_async`` internals). This suite
covers:

* the ABSENT path (pyasic_rs not installed — the real state in CI/dev), where the
  preserved public contract must hold (is_asic_rs_available False; entry points
  raise the canonical NotImplementedError so the CLI falls back), and
* the PRESENT path via a MOCKED ``pyasic_rs`` module injected into ``sys.modules``
  with the VERIFIED v0.5.x API shape (async ``MinerFactory.get_miner``/``scan``,
  ``Miner.get_data() -> MinerData(.model_dump())``, sync ``ip/make/model/firmware``
  accessors, ``set_pools_config``, ``Pool``/``PoolGroup``).

End-to-end behavior against the real compiled package + a live miner is gated on
``pip install 'dcent-toolbox[asic-rs]'`` (Python >= 3.11); these mocked tests
verify the wiring + coercion against the documented shape.
"""

from __future__ import annotations

import sys
import types

import pytest

from dcent_toolbox.core.miner import FirmwareType, MinerMake, PoolConfig
from dcent_toolbox.integrations import asic_rs


# ---------------------------------------------------------------------------
# ABSENT path — pyasic_rs not installed (the real env state).
# ---------------------------------------------------------------------------


def test_probes_the_real_package_name():
    assert asic_rs._ASIC_RS_MODULE == "pyasic_rs"


def test_message_names_pyasic_rs_and_256foundation_not_pyasic_fallback():
    msg = asic_rs.ASIC_RS_NOT_INTEGRATED_MESSAGE
    assert "pyasic_rs" in msg
    assert "256foundation" in msg
    assert "DEPRECATED" in msg and "NOT a fallback" in msg


def test_unavailable_when_absent():
    # pyasic_rs is genuinely not installed in this environment.
    if "pyasic_rs" in sys.modules:
        pytest.skip("pyasic_rs is installed in this env")
    assert asic_rs.is_asic_rs_available() is False


def test_entry_points_raise_when_absent():
    if "pyasic_rs" in sys.modules:
        pytest.skip("pyasic_rs is installed in this env")
    with pytest.raises(NotImplementedError):
        asic_rs.scan_with_asic_rs("192.168.1.0/24")
    with pytest.raises(NotImplementedError):
        asic_rs.info_with_asic_rs("192.168.1.50")
    with pytest.raises(NotImplementedError):
        asic_rs.set_pool_with_asic_rs("192.168.1.50", "stratum+tcp://pool:3333")


def test_use_or_fallback_when_absent():
    assert asic_rs._use_asic_rs_or_fallback(False) is False
    if "pyasic_rs" in sys.modules:
        pytest.skip("pyasic_rs is installed in this env")
    assert asic_rs._use_asic_rs_or_fallback(True) is False


# ---------------------------------------------------------------------------
# PRESENT path — mocked pyasic_rs with the verified API shape.
# ---------------------------------------------------------------------------


class _FakeMinerData:
    """Mimics pyasic_rs MinerData: model_dump() returns the real nested dict."""

    def __init__(self, payload: dict):
        self._payload = payload

    def model_dump(self):
        return dict(self._payload)


class _FakeMiner:
    """Mimics pyasic_rs Miner: sync identity accessors + async get_data/control."""

    def __init__(self, ip, make, model, firmware, data_payload, *, fail_get_data=False):
        self._ip = ip
        self._make = make
        self._model = model
        self._firmware = firmware
        self._data = _FakeMinerData(data_payload)
        self._fail = fail_get_data
        self.auth = None
        self.set_pools_calls = []

    def ip(self):
        return self._ip

    def make(self):
        return self._make

    def model(self):
        return self._model

    def firmware(self):
        return self._firmware

    def set_auth(self, username, password):
        self.auth = (username, password)

    async def get_data(self, exclude=None):
        if self._fail:
            raise RuntimeError("simulated get_data failure")
        return self._data

    async def set_pools_config(self, groups):
        self.set_pools_calls.append(groups)
        return True


class _FakePool:
    def __init__(self, **kwargs):
        self.kwargs = kwargs


class _FakePoolGroup:
    def __init__(self, **kwargs):
        self.kwargs = kwargs


class _FakeFactory:
    """Mimics pyasic_rs MinerFactory builder + async get_miner/scan."""

    _scan_result: list = []
    _by_ip: dict = {}

    def with_concurrent_limit(self, n):
        return self

    def with_connectivity_timeout_secs(self, s):
        return self

    def with_identification_timeout_secs(self, s):
        return self

    def with_port_check(self, b):
        return self

    @classmethod
    def from_subnet(cls, subnet):
        return cls()

    @classmethod
    def from_range(cls, rng):
        return cls()

    async def get_miner(self, ip):
        return type(self)._by_ip.get(ip)

    async def scan(self):
        return list(type(self)._scan_result)


def _install_fake_pyasic_rs(monkeypatch, *, scan_result=None, by_ip=None):
    mod = types.ModuleType("pyasic_rs")
    _FakeFactory._scan_result = scan_result or []
    _FakeFactory._by_ip = by_ip or {}
    mod.MinerFactory = _FakeFactory
    mod.Pool = _FakePool
    mod.PoolGroup = _FakePoolGroup
    monkeypatch.setitem(sys.modules, "pyasic_rs", mod)
    return mod


def _sample_data(ip="10.0.0.5"):
    # Mirrors the verified MinerData.model_dump() nested shape.
    return {
        "ip": ip,
        "mac": "aa:bb:cc:dd:ee:ff",
        "hostname": "rig5",
        "firmware_version": "v2.0.0",
        "device_info": {"make": "AntMiner", "model": "S19j Pro", "firmware": "BraiinsOS"},
        "hashrate": {"value": 100.0, "unit": "TeraHash"},  # 100 TH -> 100000 GH
        "wattage": {"watts": 3200.0},
        "is_mining": True,
        "uptime": 3600,
        "hashboards": [
            {"board_temperature": {"celsius": 62.0}},
            {"board_temperature": {"celsius": 64.0}},
        ],
        "fans": [{"rpm": 4200}, {"rpm": 4300}],
        "pools": [
            {
                "name": "group0",
                "pools": [
                    {"url": "stratum+tcp://pool.example:3333", "user": "wkr.1", "accepted_shares": 10}
                ],
            }
        ],
    }


def test_available_with_mock(monkeypatch):
    _install_fake_pyasic_rs(monkeypatch)
    assert asic_rs.is_asic_rs_available() is True


def test_info_coerces_minerdata_fields(monkeypatch):
    handle = _FakeMiner("10.0.0.5", "AntMiner", "S19j Pro", "BraiinsOS", _sample_data())
    _install_fake_pyasic_rs(monkeypatch, by_ip={"10.0.0.5": handle})
    m = asic_rs.info_with_asic_rs("10.0.0.5")
    assert m.ip == "10.0.0.5"
    assert m.model == "S19j Pro"
    assert m.make == MinerMake.BITMAIN
    assert m.firmware == FirmwareType.BRAIINSOS
    assert m.firmware_version == "v2.0.0"
    assert m.mac == "aa:bb:cc:dd:ee:ff"
    # 100 TH -> 100000 GH/s
    assert m.status.hashrate_ghs == pytest.approx(100000.0)
    assert m.status.power_w == pytest.approx(3200.0)
    assert sorted(m.status.temps) == [62.0, 64.0]
    assert sorted(m.status.fan_speeds) == [4200, 4300]
    assert len(m.pools) == 1
    assert m.pools[0].url == "stratum+tcp://pool.example:3333"
    assert m.pools[0].worker == "wkr.1"


def test_info_returns_none_miner_raises_for_fallback(monkeypatch):
    _install_fake_pyasic_rs(monkeypatch, by_ip={})  # get_miner returns None
    with pytest.raises(NotImplementedError):
        asic_rs.info_with_asic_rs("10.0.0.99")


def test_scan_subnet_returns_coerced_miners(monkeypatch):
    h1 = _FakeMiner("10.0.0.5", "AntMiner", "S19j Pro", "BraiinsOS", _sample_data("10.0.0.5"))
    h2 = _FakeMiner("10.0.0.6", "WhatsMiner", "M30S", "btminer", _sample_data("10.0.0.6"))
    _install_fake_pyasic_rs(monkeypatch, scan_result=[h1, h2])
    miners = asic_rs.scan_with_asic_rs("10.0.0.0/24")
    assert {m.ip for m in miners} == {"10.0.0.5", "10.0.0.6"}
    assert {m.make for m in miners} == {MinerMake.BITMAIN, MinerMake.MICROBT}


def test_scan_targets_uses_get_miner(monkeypatch):
    h = _FakeMiner("10.0.0.7", "AntMiner", "S21", "stock", _sample_data("10.0.0.7"))
    _install_fake_pyasic_rs(monkeypatch, by_ip={"10.0.0.7": h})
    miners = asic_rs.scan_with_asic_rs(targets=["10.0.0.7", "10.0.0.8"])  # .8 absent
    assert [m.ip for m in miners] == ["10.0.0.7"]


def test_scan_one_bad_miner_does_not_crash_scan(monkeypatch):
    good = _FakeMiner("10.0.0.5", "AntMiner", "S19", "stock", _sample_data("10.0.0.5"))
    bad = _FakeMiner(
        "10.0.0.6", "AntMiner", "S19", "stock", _sample_data("10.0.0.6"), fail_get_data=True
    )
    _install_fake_pyasic_rs(monkeypatch, scan_result=[good, bad])
    miners = asic_rs.scan_with_asic_rs("10.0.0.0/24")
    # bad miner's get_data raised -> coerced with identity-only (no telemetry) but
    # still returned; scan never crashed.
    assert {m.ip for m in miners} == {"10.0.0.5", "10.0.0.6"}


def test_set_pool_builds_poolgroup_and_calls_set_pools_config(monkeypatch):
    handle = _FakeMiner("10.0.0.5", "AntMiner", "S19", "stock", _sample_data())
    _install_fake_pyasic_rs(monkeypatch, by_ip={"10.0.0.5": handle})
    res = asic_rs.set_pool_with_asic_rs(
        "10.0.0.5",
        [PoolConfig(url="stratum+tcp://p:3333", worker="w", password="x")],
    )
    assert res["ok"] is True
    assert res["target"] == "10.0.0.5"
    assert handle.auth == ("w", "x")
    assert len(handle.set_pools_calls) == 1
    groups = handle.set_pools_calls[0]
    assert len(groups) == 1 and isinstance(groups[0], _FakePoolGroup)


def test_use_or_fallback_true_with_mock(monkeypatch):
    _install_fake_pyasic_rs(monkeypatch)
    assert asic_rs._use_asic_rs_or_fallback(True) is True


# ---------------------------------------------------------------------------
# Device-class matrix — wider asic-rs family coverage. These tests are PURE
# DATA and must pass WITHOUT pyasic_rs installed (no Rust toolchain). They run
# unconditionally (no skip guard).
# ---------------------------------------------------------------------------


def test_matrix_is_importable_without_pyasic_rs():
    # The matrix + classifier must never trigger a pyasic_rs import.
    if "pyasic_rs" in sys.modules:
        pytest.skip("pyasic_rs is installed in this env")
    rows = asic_rs.asic_rs_device_classes()
    assert rows  # non-empty
    assert asic_rs.is_asic_rs_available() is False  # still absent — no import side effect


def test_matrix_covers_the_required_wider_families():
    canon = {row["canonical"].lower() for row in asic_rs.asic_rs_device_classes()}
    # The task's required wider families (Avalon/Canaan + the 5 extras).
    for needed in ("avalonminer", "auradine", "innosilicon", "goldshell", "iceriver", "hammer"):
        assert needed in canon, f"matrix missing family {needed!r}"
    # Plus the core shipping makes.
    for core in ("antminer", "whatsminer", "bitaxe"):
        assert core in canon


def test_matrix_rows_have_consistent_shape():
    valid_makes = {m.value for m in MinerMake}
    valid_fw = {f.value for f in FirmwareType}
    for row in asic_rs.asic_rs_device_classes():
        assert set(row) == {"canonical", "aliases", "make", "firmware", "shipping"}
        assert row["make"] in valid_makes
        assert row["firmware"] in valid_fw
        assert isinstance(row["aliases"], list) and row["aliases"]
        assert isinstance(row["shipping"], bool)
        # canonical name is always one of the (lowercased) aliases.
        assert row["canonical"].lower() in row["aliases"]


@pytest.mark.parametrize(
    "make_str,expected_make",
    [
        # Shipping asic-rs Display strings.
        ("AntMiner", MinerMake.BITMAIN),
        ("WhatsMiner", MinerMake.MICROBT),
        ("AvalonMiner", MinerMake.CANAAN),
        ("Bitaxe", MinerMake.BITAXE),
        # Avalon == Canaan, multiple spellings.
        ("Avalon", MinerMake.CANAAN),
        ("avalonminer", MinerMake.CANAAN),
        ("Canaan", MinerMake.CANAAN),
        # Vendors with NO dedicated toolbox enum map to UNKNOWN (still recognised).
        ("Auradine", MinerMake.UNKNOWN),
        ("Innosilicon", MinerMake.UNKNOWN),
        ("Goldshell", MinerMake.UNKNOWN),
        ("IceRiver", MinerMake.UNKNOWN),
        ("Hammer", MinerMake.UNKNOWN),
        ("Braiins", MinerMake.UNKNOWN),
        ("SealMiner", MinerMake.UNKNOWN),
        # Drift / unknown -> UNKNOWN, never raises.
        ("totally-unknown-vendor", MinerMake.UNKNOWN),
        ("", MinerMake.UNKNOWN),
        (None, MinerMake.UNKNOWN),
    ],
)
def test_make_from_str_extended_matrix(make_str, expected_make):
    assert asic_rs._make_from_str(make_str) == expected_make


@pytest.mark.parametrize(
    "make_str,expected_make,expected_fw",
    [
        ("AntMiner", MinerMake.BITMAIN, FirmwareType.STOCK_BITMAIN),
        ("WhatsMiner", MinerMake.MICROBT, FirmwareType.STOCK_WHATSMINER),
        ("AvalonMiner", MinerMake.CANAAN, FirmwareType.STOCK_CANAAN),
        ("Bitaxe", MinerMake.BITAXE, FirmwareType.BITAXE),
        ("Braiins", MinerMake.UNKNOWN, FirmwareType.BRAIINSOS),
        ("Auradine", MinerMake.UNKNOWN, FirmwareType.UNKNOWN),
        ("Innosilicon", MinerMake.UNKNOWN, FirmwareType.UNKNOWN),
        ("Goldshell", MinerMake.UNKNOWN, FirmwareType.UNKNOWN),
        ("IceRiver", MinerMake.UNKNOWN, FirmwareType.UNKNOWN),
        ("Hammer", MinerMake.UNKNOWN, FirmwareType.UNKNOWN),
        (None, MinerMake.UNKNOWN, FirmwareType.UNKNOWN),
        ("nonsense", MinerMake.UNKNOWN, FirmwareType.UNKNOWN),
    ],
)
def test_classify_asic_rs_make(make_str, expected_make, expected_fw):
    make, fw = asic_rs.classify_asic_rs_make(make_str)
    assert make == expected_make
    assert fw == expected_fw


def test_firmware_from_str_falls_back_to_matrix_for_vendor_only_string():
    # A bare vendor make with no distro signal still yields the vendor's stock fw.
    assert asic_rs._firmware_from_str("AvalonMiner") == FirmwareType.STOCK_CANAAN
    assert asic_rs._firmware_from_str("WhatsMiner") == FirmwareType.STOCK_WHATSMINER
    # A running-distro signal still wins over the vendor make.
    assert asic_rs._firmware_from_str("braiinsos") == FirmwareType.BRAIINSOS
    assert asic_rs._firmware_from_str("vnish") == FirmwareType.VNISH


def test_longest_alias_wins_for_overlapping_tokens():
    # "avalonminer" (11 chars) must beat any shorter incidental substring.
    entry = asic_rs._match_make_entry("Some AvalonMiner 1366 rig")
    assert entry is not None
    assert entry.make == MinerMake.CANAAN


def test_shipping_flag_marks_v05x_vs_roadmap_vendors():
    rows = {row["canonical"]: row for row in asic_rs.asic_rs_device_classes()}
    # Shipping v0.5.x makes.
    for name in ("AntMiner", "WhatsMiner", "AvalonMiner", "Bitaxe", "Auradine", "Braiins"):
        assert rows[name]["shipping"] is True, name
    # Roadmap / pyasic-legacy vendors (not yet shipping in asic-rs v0.5.x).
    for name in ("Innosilicon", "Goldshell", "IceRiver", "Hammer"):
        assert rows[name]["shipping"] is False, name


def test_scan_coerces_wider_family_make_via_matrix(monkeypatch):
    # End-to-end: an Avalon device flows through coercion as CANAAN; an
    # Auradine device is recognised (model preserved) but make is UNKNOWN.
    avalon = _FakeMiner(
        "10.0.0.10", "AvalonMiner", "Avalon 1366", "stock",
        _sample_data("10.0.0.10"),
    )
    auradine = _FakeMiner(
        "10.0.0.11", "Auradine", "AT2880", "stock",
        _sample_data("10.0.0.11"),
    )
    _install_fake_pyasic_rs(monkeypatch, scan_result=[avalon, auradine])
    miners = {m.ip: m for m in asic_rs.scan_with_asic_rs("10.0.0.0/24")}
    assert miners["10.0.0.10"].make == MinerMake.CANAAN
    assert miners["10.0.0.11"].make == MinerMake.UNKNOWN
    # Auradine is still recognised — its model is preserved, not dropped.
    assert miners["10.0.0.11"].model == "AT2880"
