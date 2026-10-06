from __future__ import annotations

from types import SimpleNamespace

import pytest

from dcent_toolbox.tui.wave4_install_screen_mixin import _extract_family


@pytest.mark.parametrize(
    ("model", "family"),
    [
        ("Antminer S19j Pro", "am3-aml-s19jpro"),
        ("Antminer S19j Pro+", "am3-aml-s19jproplus"),
        ("Antminer S19j XP", "am3-aml-s19jxp"),
        ("Antminer S19 XP", "am3-aml-s19xp"),
        ("Antminer S19k Pro", "am3-aml-s19kpro"),
        ("Antminer S21", "am3-aml-s21"),
        ("Antminer S21 Pro", "am3-aml-s21pro"),
        ("Antminer S21 XP", "am3-aml-s21xp"),
        ("Antminer T21", "am3-aml-t21"),
    ],
)
def test_extract_family_uses_exact_model_when_amlogic_controller_is_observed(
    model, family
):
    miner = SimpleNamespace(model=model, control_board="Amlogic A113D")
    assert _extract_family(miner) == family


def test_extract_family_does_not_infer_modern_controller_from_model_only():
    assert _extract_family(SimpleNamespace(model="Antminer S21 Pro")) == ""
    assert _extract_family(SimpleNamespace(model="Antminer T21")) == ""


def test_extract_family_preserves_non_amlogic_s19j_controllers():
    # 2026-09 identity honesty: the marketing "S19j Pro" name alone no longer
    # promotes to am2-s19jpro — the exact controller must be observed. A bare
    # "Xilinx Zynq" board token is not an exact AM2 identity, so extraction
    # stays empty; an exact BB token (AM335x/BB18) still maps.
    assert _extract_family(
        SimpleNamespace(model="Antminer S19j Pro", control_board="Xilinx Zynq")
    ) == ""
    assert _extract_family(
        SimpleNamespace(model="Antminer S19j Pro", control_board="AM335x BB18")
    ) == "am3-bb-s19jpro"


def test_extract_family_keeps_s17_pro_policy_target_distinct_from_base_s17():
    assert _extract_family(SimpleNamespace(model="Antminer S17 Pro")) == "am2-s17p"
    assert _extract_family(SimpleNamespace(model="Antminer S17")) == "am2-s17"
