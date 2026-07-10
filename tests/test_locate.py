"""Supremacy S5.6 — `dcent locate` mocked per-firmware dispatch tests."""

from __future__ import annotations

import argparse
import asyncio

import pytest

from dcent_toolbox.cli.commands import locate as locate_cmd
from dcent_toolbox.core.batch import BatchResult
from dcent_toolbox.core.miner import FirmwareType, Miner


# --- Method selection ----------------------------------------------------


@pytest.mark.parametrize(
    "firmware,expected",
    [
        (FirmwareType.LUXOS, "luxos-cli"),
        (FirmwareType.BRAIINSOS, "braiinsos-grpc-or-gpio"),
        (FirmwareType.DCENTOS, "dcentos-rest-or-gpio"),
        (FirmwareType.STOCK_BITMAIN, "stock-gpio-best-effort"),
        (FirmwareType.UNKNOWN, "unsupported"),
    ],
)
def test_select_method_matches_firmware(firmware, expected):
    assert locate_cmd.select_method(firmware) == expected


# --- locate_one dispatch -------------------------------------------------


def _make_miner(ip="192.168.1.10", firmware=FirmwareType.LUXOS):
    return Miner(ip=ip, firmware=firmware)


def test_locate_one_routes_luxos_to_cli(monkeypatch):
    miner = _make_miner(firmware=FirmwareType.LUXOS)

    async def fake_detect(m, password=None):
        m.firmware = FirmwareType.LUXOS

    async def fake_cli(m, **kwargs):
        return True, "luxminer-cli locate"

    async def fake_gpio(m, **kwargs):
        raise AssertionError("LuxOS should not fall through to GPIO")

    monkeypatch.setattr(locate_cmd, "detect_firmware", fake_detect)
    monkeypatch.setattr(locate_cmd, "locate_via_luxos_cli", fake_cli)
    monkeypatch.setattr(locate_cmd, "locate_via_ssh_gpio", fake_gpio)

    result = asyncio.run(locate_cmd.locate_one(
        miner, duration=10, turn_off=False, password=None,
    ))
    assert result.success
    assert result.data["method"] == "luxos-cli"


def test_locate_one_falls_through_to_gpio_when_luxos_cli_fails(monkeypatch):
    miner = _make_miner(firmware=FirmwareType.LUXOS)

    async def fake_detect(m, password=None):
        m.firmware = FirmwareType.LUXOS

    async def fake_cli(m, **kwargs):
        return False, "luxminer-cli missing"

    async def fake_gpio(m, **kwargs):
        return True, "ssh gpio60"

    monkeypatch.setattr(locate_cmd, "detect_firmware", fake_detect)
    monkeypatch.setattr(locate_cmd, "locate_via_luxos_cli", fake_cli)
    monkeypatch.setattr(locate_cmd, "locate_via_ssh_gpio", fake_gpio)

    result = asyncio.run(locate_cmd.locate_one(
        miner, duration=10, turn_off=False, password=None,
    ))
    assert result.success


def test_locate_one_braiins_uses_gpio_path(monkeypatch):
    miner = _make_miner(firmware=FirmwareType.BRAIINSOS)

    async def fake_detect(m, password=None):
        m.firmware = FirmwareType.BRAIINSOS

    seen_gpio = {}

    async def fake_gpio(m, *, gpio, **kwargs):
        seen_gpio["gpio"] = gpio
        seen_gpio.update(kwargs)
        return True, f"ssh gpio{gpio}"

    monkeypatch.setattr(locate_cmd, "detect_firmware", fake_detect)
    monkeypatch.setattr(locate_cmd, "locate_via_ssh_gpio", fake_gpio)

    result = asyncio.run(locate_cmd.locate_one(
        miner, duration=15, turn_off=False, password=None,
    ))
    assert result.success
    assert seen_gpio["gpio"] == locate_cmd.LED_GPIO_TABLE[FirmwareType.BRAIINSOS]
    assert seen_gpio["duration"] == 15


def test_locate_one_unknown_firmware_returns_unsupported(monkeypatch):
    miner = _make_miner(firmware=FirmwareType.UNKNOWN)

    async def fake_detect(m, password=None):
        m.firmware = FirmwareType.UNKNOWN

    async def boom(*a, **kw):
        raise AssertionError("must not contact target on unsupported firmware")

    monkeypatch.setattr(locate_cmd, "detect_firmware", fake_detect)
    monkeypatch.setattr(locate_cmd, "locate_via_ssh_gpio", boom)
    monkeypatch.setattr(locate_cmd, "locate_via_luxos_cli", boom)

    result = asyncio.run(locate_cmd.locate_one(
        miner, duration=10, turn_off=False, password=None,
    ))
    assert not result.success
    assert result.data["state_override"] == locate_cmd.LOCATE_STATE_UNSUPPORTED
    assert (
        result.data["proof_scope"] == locate_cmd.PROOF_SCOPE_UNSUPPORTED_FIRMWARE
    )


def test_locate_one_off_path_passes_turn_off_flag(monkeypatch):
    miner = _make_miner(firmware=FirmwareType.BRAIINSOS)

    async def fake_detect(m, password=None):
        m.firmware = FirmwareType.BRAIINSOS

    seen = {}

    async def fake_gpio(m, **kwargs):
        seen.update(kwargs)
        return True, "ssh gpio906"

    monkeypatch.setattr(locate_cmd, "detect_firmware", fake_detect)
    monkeypatch.setattr(locate_cmd, "locate_via_ssh_gpio", fake_gpio)

    asyncio.run(locate_cmd.locate_one(
        miner, duration=0, turn_off=True, password=None,
    ))
    assert seen["turn_off"] is True


# --- CLI smoke -----------------------------------------------------------


def _build_args(**overrides):
    args = argparse.Namespace(
        targets=["192.168.1.10"],
        duration=30,
        off=False,
        dry_run=True,
        yes=False,
        output_format="json",
        password=None,
        concurrency=1,
    )
    for k, v in overrides.items():
        setattr(args, k, v)
    return args


def test_locate_cli_dry_run_emits_dry_run_ready_state(capsys):
    locate_cmd.run(_build_args())
    captured = capsys.readouterr()
    assert "dry_run_ready" in captured.out
    assert "not_target_contacted" in captured.out


def test_locate_cli_off_dry_run_describes_turn_off(capsys):
    locate_cmd.run(_build_args(off=True, duration=0))
    captured = capsys.readouterr()
    assert "turn off" in captured.out
