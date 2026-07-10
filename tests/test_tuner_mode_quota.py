"""ePIC UMC OS V1.18.2 analog — `hashrate-quota` TunerMode renderer +
validator coverage for `dcent_toolbox.exploits.tuner_mode_config`.

These pin the *exact TOML* the toolbox writes to /data/dcentrald.toml
for the new mode — the Rust `TunerMode::HashrateQuota` serde contract
deserializes this block, so the field names/shape are load-bearing.
All offline; no SSH, no miner contact.
"""

from __future__ import annotations

import pytest

from dcent_toolbox.exploits import tuner_mode_config as tmc


# --------------------------------------------------------------------------
# _render_block — the TOML the Rust serde enum must round-trip
# --------------------------------------------------------------------------


def test_render_block_fraction_emits_canonical_toml():
    block = tmc._render_block(
        mode="hashrate-quota",
        quota_fraction=0.6,
        rated_max_ths=100.0,
        rated_max_watts=3000,
        home_mode=True,
    )
    assert '[autotune]' in block
    assert 'mode = "hashrate-quota"' in block
    assert "fraction = 0.6" in block
    assert "absolute_ths" not in block  # mutually exclusive
    assert "rated_max_ths = 100.0" in block
    assert "rated_max_watts = 3000" in block
    assert "home_mode = true" in block


def test_render_block_absolute_ths_emits_canonical_toml():
    block = tmc._render_block(
        mode="hashrate-quota",
        quota_absolute_ths=42.5,
        rated_max_ths=110.0,
        rated_max_watts=3250,
        home_mode=False,
    )
    assert 'mode = "hashrate-quota"' in block
    assert "absolute_ths = 42.5" in block
    assert "fraction" not in block
    assert "home_mode = false" in block


def test_render_block_defaults_rated_envelope_when_omitted():
    block = tmc._render_block(
        mode="hashrate-quota",
        quota_fraction=0.5,
    )
    assert f"rated_max_ths = {float(tmc.DEFAULT_RATED_MAX_THS)}" in block
    assert f"rated_max_watts = {int(tmc.DEFAULT_RATED_MAX_WATTS)}" in block


def test_render_block_quota_requires_a_payload():
    with pytest.raises(ValueError):
        tmc._render_block(mode="hashrate-quota")


# --------------------------------------------------------------------------
# _validate — client-side sanity gate (daemon re-validates + clamps)
# --------------------------------------------------------------------------


def _val(**kw):
    base = dict(
        voltage_mv=None, target_watts=None, target_ths=None, freq_mhz=None,
    )
    base.update(kw)
    return tmc._validate("hashrate-quota", **base)


def test_validate_accepts_fraction_in_range():
    assert _val(quota_fraction=0.6) is None
    assert _val(quota_fraction=tmc.HASHRATE_QUOTA_MIN_FRACTION) is None
    assert _val(quota_fraction=1.0) is None


def test_validate_rejects_out_of_range_fraction():
    assert _val(quota_fraction=0.0) is not None
    assert _val(quota_fraction=1.5) is not None
    assert _val(quota_fraction=-0.2) is not None


def test_validate_rejects_neither_or_both_payloads():
    assert _val() is not None  # neither
    assert _val(quota_fraction=0.5, quota_absolute_ths=20.0) is not None


def test_validate_rejects_nonpositive_absolute_and_rated():
    assert _val(quota_absolute_ths=0.0) is not None
    assert _val(quota_absolute_ths=-5.0) is not None
    assert _val(quota_fraction=0.5, rated_max_ths=0.0) is not None
    assert _val(quota_fraction=0.5, rated_max_watts=0) is not None


def test_validate_accepts_absolute_ths_happy_path():
    assert _val(quota_absolute_ths=42.5) is None


def test_hashrate_quota_is_a_valid_mode():
    assert "hashrate-quota" in tmc.VALID_MODES


# --------------------------------------------------------------------------
# apply_tuner_mode refuses non-DCENT_OS firmware (no SSH on the path)
# --------------------------------------------------------------------------


def test_apply_tuner_mode_quota_refuses_non_dcentos(monkeypatch):
    import asyncio

    from dcent_toolbox.core.miner import Miner, FirmwareType

    m = Miner(ip="192.168.1.50")
    m.firmware = FirmwareType.BRAIINSOS

    res = asyncio.run(
        tmc.apply_tuner_mode(
            m, "hashrate-quota", quota_fraction=0.5,
        )
    )
    assert res.success is False
    assert "DCENT_OS-only" in res.message
