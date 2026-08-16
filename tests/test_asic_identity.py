# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""ASIC identity: catalog resolver + attaching the ASIC to a detected device."""

from __future__ import annotations

from dcent_toolbox.core import board_catalog as bc
from dcent_toolbox.core.detector import _sync_platform_basics
from dcent_toolbox.core.miner import FirmwareType, Miner, PlatformProfile


# ── the conservative single-chip resolver ──────────────────────────────────
def test_resolver_returns_single_chip_targets():
    assert bc.resolve_asic_for_target("am2-s19jpro-zynq") == "BM1362"
    assert bc.resolve_asic_for_target("bitaxe-gamma") == "BM1370"
    assert bc.resolve_asic_for_target("amlogic-s19jproplus") == "BM1362"
    assert bc.resolve_asic_for_target("amlogic-s19jxp") == "BM1366"
    assert bc.resolve_asic_for_target("amlogic-s21") == "BM1368"
    assert bc.resolve_asic_for_target("amlogic-s21pro") == "BM1370"


def test_resolver_is_conservative_on_multichip_and_unknown():
    # am1-s9 spans a whole generation {BM1387,BM1391,BM1393} → never guessed.
    assert bc.resolve_asic_for_target("am1-s9") == ""
    assert bc.resolve_asic_for_target("no-such-target") == ""


def test_resolver_never_inverts_the_s21_safety_split():
    # The single most important property: base S21 can never resolve to BM1370
    # and S21 Pro/XP can never resolve to BM1368.
    assert bc.resolve_asic_for_target("amlogic-s21") != "BM1370"
    assert bc.resolve_asic_for_target("amlogic-s21pro") != "BM1368"
    assert bc.resolve_asic_for_target("amlogic-s21xp") != "BM1368"


# ── PlatformProfile carries the ASIC ───────────────────────────────────────
def test_platform_profile_asic_field_and_dict():
    p = PlatformProfile(asic="BM1362")
    assert p.asic == "BM1362"
    assert p.to_dict()["asic"] == "BM1362"
    assert PlatformProfile().to_dict()["asic"] == ""  # default empty


# ── _sync_platform_basics attaches the ASIC ────────────────────────────────
def _miner_with_target(board_target: str, **plat) -> Miner:
    m = Miner(ip="127.0.0.1", firmware=FirmwareType.DCENTOS)
    m.platform = PlatformProfile(board_target=board_target, **plat)
    return m


def test_sync_attaches_catalog_asic_for_canonical_single_chip_target():
    m = _miner_with_target("am2-s19jpro-zynq")
    _sync_platform_basics(m)
    assert m.platform.asic == "BM1362"


def test_sync_is_conservative_for_a_multichip_target():
    m = _miner_with_target("am1-s9")
    _sync_platform_basics(m)
    assert m.platform.asic == ""  # never guesses which chip of the generation


def test_sync_preserves_a_device_reported_asic():
    # device truth (already set) is not overwritten by the catalog.
    m = _miner_with_target("am2-s19jpro-zynq", asic="BM1362")
    _sync_platform_basics(m)
    assert m.platform.asic == "BM1362"


def test_sync_flags_asic_conflict_between_device_and_catalog():
    # a unit CLAIMING S21 Pro (BM1370 target) but REPORTING BM1368 = red flag.
    m = _miner_with_target("amlogic-s21pro", asic="BM1368")
    _sync_platform_basics(m)
    assert m.platform.asic == "BM1368"  # device report kept as-is
    assert any("asic-conflict" in e for e in m.platform.evidence)


def test_sync_no_conflict_when_device_and_catalog_agree():
    m = _miner_with_target("amlogic-s21pro", asic="BM1370")
    _sync_platform_basics(m)
    assert not any("asic-conflict" in e for e in m.platform.evidence)
