# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""REL-03 privacy refactor: home-unit identity is config-driven, not baked in.

The operator's private lab topology (IP ``203.0.113.25`` / MAC
``aa:bb:cc:dd:ee:ff``) must NOT ship in the PyPI wheel. These tests prove:

  * the shipped default identity sets are EMPTY (nothing auto-identified);
  * no IP/MAC literal remains in the shipped ``home_units.py`` source;
  * an operator re-enables auto-identification (and the load-bearing ≤30% fan
    cap) purely via environment configuration;
  * the empty-default guards do not accidentally match a miner with no MAC.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from dcent_toolbox.cli.commands import fan
from dcent_toolbox.core import home_units
from dcent_toolbox.core.miner import FirmwareType, Miner

_XIL25_IP = "203.0.113.25"
_XIL25_MAC = "aa:bb:cc:dd:ee:ff"

_HOME_UNIT_ENV_VARS = (
    "DCENT_HOME_UNIT_IPS",
    "DCENT_HOME_UNIT_MACS",
    "DCENT_XIL25_IP",
    "DCENT_XIL25_MAC",
)


def _clear_home_unit_env(monkeypatch) -> None:
    for var in _HOME_UNIT_ENV_VARS:
        monkeypatch.delenv(var, raising=False)


def _set_args(**overrides: Any) -> argparse.Namespace:
    base = dict(
        targets=[_XIL25_IP],
        percent=50,
        force=False,
        dry_run=False,
        yes=True,
        output_format="json",
    )
    base.update(overrides)
    return argparse.Namespace(**base)


# ---------------------------------------------------------------------------
# Shipped default is EMPTY; no literal in source.
# ---------------------------------------------------------------------------


def test_default_home_unit_sets_are_empty(monkeypatch):
    _clear_home_unit_env(monkeypatch)
    assert home_units.home_unit_ips() == frozenset()
    assert home_units.home_unit_macs() == frozenset()
    assert home_units.xil25_ip() == ""
    assert home_units.xil25_mac() == ""


def test_fan_cap_constant_preserved():
    # Load-bearing: the ≤30% home-unit fan ceiling must not drift.
    assert home_units.HOME_UNIT_FAN_MAX_PERCENT == 30


def test_no_shipped_ip_or_mac_literal_in_home_units_source():
    source = Path(home_units.__file__).read_text(encoding="utf-8")
    assert _XIL25_IP not in source, "private lab IP literal leaked into shipped source"
    assert _XIL25_MAC not in source, "private home-unit MAC literal leaked into shipped source"


def test_no_shipped_ip_or_mac_literal_in_fan_command_source():
    source = Path(fan.__file__).read_text(encoding="utf-8")
    assert _XIL25_IP not in source
    assert _XIL25_MAC not in source


# ---------------------------------------------------------------------------
# Identity resolution: unset => nothing; configured => matches.
# ---------------------------------------------------------------------------


def test_25_miner_not_identified_when_unconfigured(monkeypatch):
    _clear_home_unit_env(monkeypatch)
    miner = Miner(ip=_XIL25_IP, mac=_XIL25_MAC)
    assert fan._is_home_unit(miner) is False
    assert fan._is_xil25(miner) is False
    # And the exact-lab unit fan-write block does not fire (miner is not DCENT_OS).
    assert fan._fan_write_block_reason(miner) is None


def test_25_miner_identified_when_mac_configured(monkeypatch):
    _clear_home_unit_env(monkeypatch)
    # Uppercase in env also proves MAC normalization.
    monkeypatch.setenv("DCENT_HOME_UNIT_MACS", "aa:bb:cc:dd:ee:ff")
    miner = Miner(ip=_XIL25_IP, mac=_XIL25_MAC)
    assert fan._is_home_unit(miner) is True


def test_25_miner_identified_by_ip_when_ip_configured(monkeypatch):
    _clear_home_unit_env(monkeypatch)
    monkeypatch.setenv("DCENT_HOME_UNIT_IPS", _XIL25_IP)
    # MAC-less miner still matches by IP.
    assert fan._is_home_unit(Miner(ip=_XIL25_IP)) is True


def test_env_list_is_comma_split_stripped_and_mac_lowercased(monkeypatch):
    _clear_home_unit_env(monkeypatch)
    monkeypatch.setenv("DCENT_HOME_UNIT_IPS", " 203.0.113.25 , 203.0.113.26 ")
    monkeypatch.setenv("DCENT_HOME_UNIT_MACS", "AA:BB:CC:DD:EE:FF, 11:22:33:44:55:66")
    assert home_units.home_unit_ips() == frozenset({"203.0.113.25", "203.0.113.26"})
    assert home_units.home_unit_macs() == frozenset(
        {"aa:bb:cc:dd:ee:ff", "11:22:33:44:55:66"}
    )


def test_xil25_identity_is_also_a_home_unit(monkeypatch):
    _clear_home_unit_env(monkeypatch)
    monkeypatch.setenv("DCENT_XIL25_MAC", _XIL25_MAC)
    miner = Miner(ip=_XIL25_IP, mac=_XIL25_MAC)
    assert fan._is_xil25(miner) is True
    assert fan._is_home_unit(miner) is True


def test_empty_mac_miner_not_blocked_when_unconfigured(monkeypatch):
    """Regression guard: an unconfigured (empty) constant must not match a
    miner that also has an empty MAC."""
    _clear_home_unit_env(monkeypatch)
    miner = Miner(ip="192.168.1.5", mac="")
    assert fan._is_home_unit(miner) is False
    assert fan._is_xil25(miner) is False
    assert fan._fan_write_block_reason(miner) is None


def test_xil25_block_fires_when_configured(monkeypatch):
    _clear_home_unit_env(monkeypatch)
    monkeypatch.setenv("DCENT_XIL25_MAC", _XIL25_MAC)
    miner = Miner(ip=_XIL25_IP, mac=_XIL25_MAC)
    reason = fan._fan_write_block_reason(miner)
    assert reason is not None
    assert "Exact lab unit/XIL S19j Pro fan writes are refused" in reason


# ---------------------------------------------------------------------------
# End-to-end fan-cap behavior through run_set.
# ---------------------------------------------------------------------------


def test_fan_cap_does_not_fire_when_unconfigured(monkeypatch, capsys):
    _clear_home_unit_env(monkeypatch)
    miner = Miner(ip=_XIL25_IP, mac=_XIL25_MAC)  # UNKNOWN firmware
    monkeypatch.setattr(fan, "get_targets", lambda args: [miner])

    async def fail_detect(*args, **kwargs):
        raise AssertionError("must not contact miner during dry-run")

    monkeypatch.setattr(fan, "detect_firmware", fail_detect)

    fan.run_set(_set_args(percent=50, dry_run=True))

    row = json.loads(capsys.readouterr().out)["results"][0]
    assert row["fan_write_state"] == "dry_run_ready"
    assert "Refused: home unit" not in row["detail"]


def test_fan_cap_fires_when_mac_configured(monkeypatch, capsys):
    _clear_home_unit_env(monkeypatch)
    monkeypatch.setenv("DCENT_HOME_UNIT_MACS", _XIL25_MAC)
    miner = Miner(ip=_XIL25_IP, mac=_XIL25_MAC)
    monkeypatch.setattr(fan, "get_targets", lambda args: [miner])

    async def fail_detect(*args, **kwargs):
        raise AssertionError("cap must refuse before any miner contact")

    monkeypatch.setattr(fan, "detect_firmware", fail_detect)

    # Not a dry-run and yes=True: only the home-unit cap should stop it.
    fan.run_set(_set_args(percent=50, dry_run=False))

    row = json.loads(capsys.readouterr().out)["results"][0]
    assert row["success"] is False
    assert row["fan_write_state"] == "command_failed"
    assert row["proof_scope"] == "fan_command_failed"
    assert "Refused: home unit" in row["detail"]
    assert "30%" in row["detail"]
    assert "--force" in row["detail"]


def test_fan_cap_honored_via_force_when_configured(monkeypatch, capsys):
    """--force overrides the home-unit cap even when the unit is configured."""
    _clear_home_unit_env(monkeypatch)
    monkeypatch.setenv("DCENT_HOME_UNIT_MACS", _XIL25_MAC)
    miner = Miner(ip=_XIL25_IP, mac=_XIL25_MAC, firmware=FirmwareType.UNKNOWN)
    monkeypatch.setattr(fan, "get_targets", lambda args: [miner])

    fan.run_set(_set_args(percent=50, force=True, dry_run=True))

    row = json.loads(capsys.readouterr().out)["results"][0]
    # Cap bypassed by --force -> we reach the dry-run plan, not a refusal.
    assert row["fan_write_state"] == "dry_run_ready"
    assert "Refused: home unit" not in row["detail"]
