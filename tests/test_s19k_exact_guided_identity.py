# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Exact S19k guide identity; pure planning, no miner or writer calls."""

from types import SimpleNamespace

import pytest

from dcent_toolbox.core.device_capabilities import observations_from_miner
from dcent_toolbox.core.guided_install import (
    BOARD_ALIASES,
    MODEL_KEYS,
    compat_verdict,
    route_row_for_model,
)
from dcent_toolbox.core.homer_guide import BADGE_SD_TRIAL, BADGE_UPGRADE, guide_pick


@pytest.mark.parametrize("key", ["am3-s19k", " AM3-S19K ", "Am3-S19k"])
def test_exact_registered_key_selects_its_own_train(key):
    row = route_row_for_model(key)
    assert row is not None
    assert row.train_name == row.board_target == row.canonical_board_target == "am3-s19k"
    assert row.install_route == "self_update_only"
    assert row.admission_ring == "Beta"


@pytest.mark.parametrize("source", ["dcentos", " DCENTOS "])
def test_exact_registered_self_update_is_visible_without_new_admission(source):
    verdict = compat_verdict("am3-s19k", source)
    assert verdict.state == "self_update_allowed"
    assert verdict.matrix_row.board_target == "am3-s19k"
    assert verdict.matrix_row.persistent_update_allowed is True
    assert verdict.matrix_row.install_authorization == "lab_only"
    assert verdict.matrix_row.external_media_write_allowed is False
    assert verdict.matrix_row.external_media_mode == "none"
    routes = guide_pick(" am3-s19k ", source, target_ip="192.0.2.10")
    assert len(routes) == 1
    assert routes[0].badge == BADGE_UPGRADE
    assert routes[0].selectable is True
    assert routes[0].execute_command == "dcent install 192.0.2.10 --source dcentos"


@pytest.mark.parametrize("source", ["", "unknown", "stock", "braiinsos", "vnish", "luxos", "epic_umcos"])
def test_exact_registered_route_never_grants_first_install_or_sd(source):
    verdict = compat_verdict("am3-s19k", source, accept_risk=True)
    assert verdict.state == "refused"
    routes = guide_pick("am3-s19k", source)
    assert len(routes) == 1
    assert all(not route.selectable and route.badge != BADGE_SD_TRIAL for route in routes)


@pytest.mark.parametrize("key", ["am3-s19kpro", " AM3-S19KPRO ", "s19k-pro", "s19kpro"])
@pytest.mark.parametrize("accept_risk", [False, True])
def test_distinct_registered_nopic_and_friendly_names_stay_denied(key, accept_risk):
    row = route_row_for_model(key)
    assert row is not None
    assert row.train_name == "am3-s19kpro"
    assert row.admission_ring == "Unsupported"
    verdict = compat_verdict(key, "dcentos", accept_risk=accept_risk)
    assert verdict.state == "refused"
    assert verdict.matrix_row.board_target == "am3-s19kpro"
    assert verdict.matrix_row.persistent_update_allowed is False


@pytest.mark.parametrize("target", ["amlogic-s19k", "cv1835-s19kpro", "am3-bb", "am3-bb-s19jpro", "am3-aml-s19kpro"])
def test_controller_labels_are_not_new_s19k_alias_authority(target):
    assert target not in BOARD_ALIASES
    row = route_row_for_model(target)
    assert row is None or row.canonical_board_target != "am3-s19k"
    assert all(route.board_target != "am3-s19k" for route in guide_pick(target, "dcentos"))


@pytest.mark.parametrize("target", ["am3-s19k", "am3-s19kpro"])
def test_live_projection_retains_exact_identity_and_denied_sibling(target):
    miner = SimpleNamespace(
        ip="192.0.2.10", firmware="dcentos", model="Antminer S19k Pro",
        platform=SimpleNamespace(board_target=target, board_family="amlogic"),
    )
    observation = observations_from_miner(miner)
    assert observation.board_target == target
    routes = guide_pick(observation.board_target, "dcentos")
    if target == "am3-s19k":
        assert len(routes) == 1 and routes[0].selectable
        assert routes[0].badge == BADGE_UPGRADE
    else:
        assert not any(route.selectable for route in routes)


def test_unrelated_existing_controller_aliases_remain_exact():
    assert BOARD_ALIASES == {
        "am2-s19jpro-zynq": "am2-s19j",
        "am1-s9-stock-nand": "am1-s9",
        "amlogic-s21": "am3-s21",
        "amlogic-s21pro": "am3-s21pro",
        "am2-s17": "am2-s17p",
        "amlogic-s19jproplus": "am3-s19jproplus",
    }
    assert MODEL_KEYS["s19k-pro"] == MODEL_KEYS["s19kpro"] == "am3-s19kpro"
