# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Keep registered S19k image identity distinct from controller labels."""

import pytest

from dcent_toolbox.core.device_capabilities import (
    _canonicalize_known_target,
    apply_unique_platform_identity,
    build_capability_profile,
    observations_from_miner,
)
from dcent_toolbox.core.homer_guide import BADGE_UPGRADE, guide_pick
from dcent_toolbox.core.install_methods import (
    InstallMethod,
    MethodClass,
    classify,
)
from dcent_toolbox.core.miner import FirmwareType, Miner, MinerMake, PlatformProfile


def _miner(target, *, family="amlogic", firmware=FirmwareType.DCENTOS):
    return Miner(
        ip="192.0.2.10",
        make=MinerMake.BITMAIN,
        model="Antminer S19k Pro",
        firmware=firmware,
        confirmed_miner=True,
        platform=PlatformProfile(board_target=target, board_family=family),
    )


@pytest.mark.parametrize("target", ["am3-s19k", "am3-s19kpro"])
@pytest.mark.parametrize("spelling", ["exact", "upper", "space"])
def test_registered_normalization_is_exact_and_idempotent(target, spelling):
    value = target.upper() if spelling == "upper" else f" {target} " if spelling == "space" else target
    assert _canonicalize_known_target(value) == target
    assert _canonicalize_known_target(_canonicalize_known_target(value)) == target


@pytest.mark.parametrize("target", ["am3-s19k", "am3-s19kpro"])
@pytest.mark.parametrize("family", ["amlogic", "unknown"])
def test_detector_identity_writer_preserves_exact_key_and_controller_family(target, family):
    miner = _miner(target, family=family)
    apply_unique_platform_identity(miner)
    apply_unique_platform_identity(miner)
    assert miner.platform.board_target == target
    assert miner.platform.board_family == "amlogic"
    assert "identity:dropped-marketing-board-target" not in miner.platform.evidence


@pytest.mark.parametrize("target", ["am3-s19k", "am3-s19kpro"])
def test_observation_and_wire_dictionary_retain_registered_key(target):
    miner = _miner(target)
    observation = observations_from_miner(miner)
    assert observation.board_target == target
    assert observation.to_dict()["board_target"] == target
    assert miner.platform.board_target == target


@pytest.mark.parametrize("target", ["am3-s19k", "am3-s19kpro"])
def test_profile_preserves_exact_policy_key_without_sibling_compatibility(target):
    profile = build_capability_profile(observations_from_miner(_miner(target)))
    assert profile.board_target == target
    assert profile.board_family == "amlogic"
    assert profile.compatible_dcentos_targets == (target,)
    assert profile.candidate_board_targets == (target,)
    assert profile.customer_writable is False
    assert profile.flash_allowed is False
    assert not profile.blockers
    network = classify(target, InstallMethod.NETWORK_OTA)
    expected = MethodClass.DETECT_ONLY if target == "am3-s19kpro" else MethodClass.HIDDEN_BEHIND_FLAG
    assert network.klass is expected


@pytest.mark.parametrize("target", ["am3-s19k", "am3-s19kpro"])
@pytest.mark.parametrize("family", ["cv1835", "am3-bb"])
def test_registered_key_keeps_existing_controller_family_conflict_refusal(target, family):
    profile = build_capability_profile(observations_from_miner(_miner(target, family=family)))
    assert profile.board_target == ""
    assert profile.blockers
    assert any("is family amlogic" in blocker for blocker in profile.blockers)
    assert profile.next_action["kind"] == "observe"


@pytest.mark.parametrize("target", ["am3-s19k", "am3-s19kpro"])
def test_exact_stock_identity_keeps_s19k_access_evidence_gap(target):
    miner = _miner(target, firmware=FirmwareType.STOCK_BITMAIN)
    miner.ports_open = [80]
    profile = build_capability_profile(observations_from_miner(miner))
    assert profile.access_prep["strategy"] == "s19k-aml-access-evidence-gap"
    assert profile.access_prep["command"] == "dcent board-advisor --board-target am3-s19k"
    assert profile.flash_allowed is False
    assert all(not route.selectable for route in guide_pick(target, "stock"))


@pytest.mark.parametrize("target", ["amlogic-s19k", "am3-aml-s19kpro", "am3-aml-s19k"])
def test_coarse_and_legacy_controller_labels_gain_no_registered_authority(target):
    assert _canonicalize_known_target(target) == "amlogic-s19k"
    miner = _miner(target)
    apply_unique_platform_identity(miner)
    assert observations_from_miner(miner).board_target == "amlogic-s19k"
    assert not any(route.selectable for route in guide_pick("amlogic-s19k", "dcentos"))


@pytest.mark.parametrize("target", ["cv1835-s19kpro", "am3-bb", "am3-bb-s19jpro"])
def test_distinct_controller_ids_are_not_registered_s19k_aliases(target):
    assert _canonicalize_known_target(target) == target
    assert all(route.board_target != "am3-s19k" for route in guide_pick(target, "dcentos"))


@pytest.mark.parametrize("target", ["am3-s19k", "am3-s19kpro"])
def test_actual_guide_detection_boundary_keeps_exact_registered_identity(monkeypatch, target):
    from dcent_toolbox.core import detector, homer_guide

    miner = _miner(target)
    calls = []

    async def authored_detect(probe):
        # Real identity writer/projection/guide code, authored transport only.
        assert isinstance(probe, Miner) and probe.ip == miner.ip
        calls.append(probe.ip)
        apply_unique_platform_identity(miner)
        return miner

    monkeypatch.setattr(detector, "detect_firmware", authored_detect)
    detection = homer_guide._cli_detect(miner.ip, interactive=False)
    assert calls == [miner.ip]
    assert detection.found and detection.board_target == target
    assert detection.firmware == "dcentos"
    routes = guide_pick(detection.board_target, detection.firmware)
    updates = [route for route in routes if route.selectable and route.badge == BADGE_UPGRADE]
    if target == "am3-s19k":
        assert len(updates) == 1 and updates[0].board_target == target
    else:
        assert not any(route.selectable for route in routes)
        assert not updates


@pytest.mark.parametrize("target", ["am3-s19k", "am3-s19kpro"])
@pytest.mark.parametrize("firmware", ["stock", "braiinsos", "unknown"])
def test_preserved_identity_does_not_change_source_or_first_install_gate(target, firmware):
    observation = observations_from_miner(_miner(target, firmware=firmware))
    assert observation.board_target == target
    assert observation.firmware == firmware
    assert not any(route.selectable for route in guide_pick(target, firmware))


@pytest.mark.parametrize("target", ["Antminer S19k Pro", "s19k-pro", "am3-s19k-new"])
def test_marketing_or_unknown_suffix_cannot_mint_registered_identity(target):
    assert _canonicalize_known_target(target) == ""
