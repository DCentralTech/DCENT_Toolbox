# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""G16: detector must not write marketing names into board_target/family."""

from __future__ import annotations

from dcent_toolbox.cli.commands.detect import _detect_row
from dcent_toolbox.core.device_capabilities import apply_unique_platform_identity
from dcent_toolbox.core.detector import _sync_platform_basics
from dcent_toolbox.core.miner import FirmwareType, Miner, MinerMake, PlatformProfile


def _bitmain(model: str, **kwargs) -> Miner:
    return Miner(
        ip="203.0.113.25",
        make=MinerMake.BITMAIN,
        model=model,
        firmware=FirmwareType.STOCK_BITMAIN,
        ports_open=[80, 4028],
        platform=PlatformProfile(),
        **kwargs,
    )


def test_sync_s19j_pro_does_not_guess_amlogic_or_copy_model():
    miner = _bitmain("Antminer S19j Pro")
    _sync_platform_basics(miner)
    assert miner.platform.board_target == ""
    assert miner.platform.board_family in ("", "unknown")
    assert miner.platform.board_target != miner.model
    assert miner.platform.board_family != "amlogic"


def test_sync_s21_model_only_is_not_a_board():
    miner = _bitmain("Antminer S21")
    _sync_platform_basics(miner)
    assert miner.platform.board_target == ""
    assert miner.platform.board_family in ("", "unknown")
    assert miner.platform.board_family != "amlogic"


def test_sync_s19k_is_not_s21():
    miner = _bitmain("Antminer S19k Pro")
    _sync_platform_basics(miner)
    assert miner.platform.board_target == ""
    assert "s21" not in miner.platform.board_target.lower()
    assert miner.platform.board_family != "amlogic"


def test_sync_s19_base_is_not_s19_pro():
    miner = _bitmain("Antminer S19")
    _sync_platform_basics(miner)
    assert miner.platform.board_target == ""
    assert "s19pro" not in miner.platform.board_target.lower()
    assert miner.platform.board_family != "am2"


def test_sync_unique_s19_pro_writes_catalog_id():
    # S19 Pro now ships across AM2 Zynq, AM3-BB, and CV1835 control boards;
    # model string alone must stay ambiguous (G16) until hardware evidence
    # uniquely identifies the controller family.
    ambiguous = _bitmain("Antminer S19 Pro")
    _sync_platform_basics(ambiguous)
    assert ambiguous.platform.board_target == ""
    assert ambiguous.platform.board_family in ("", "unknown")

    miner = _bitmain("Antminer S19 Pro")
    miner.platform.evidence.append("get_system_info.cgi:xilinx-4")
    _sync_platform_basics(miner)
    assert miner.platform.board_target == "am2-s19pro"
    assert miner.platform.board_family == "am2"
    assert miner.platform.board_target != "Antminer S19 Pro"


def test_sync_unique_s9_writes_catalog_id_not_marketing_name():
    miner = _bitmain("Antminer S9")
    _sync_platform_basics(miner)
    assert miner.platform.board_target == "am1-s9"
    assert miner.platform.board_family == "am1"
    assert miner.platform.board_target != "Antminer S9"
    assert "identity:unique-catalog" in miner.platform.evidence


def test_apply_clears_poisoned_marketing_target():
    miner = _bitmain("Antminer S19j Pro")
    miner.platform.board_target = "Antminer S19j Pro"
    miner.platform.board_family = "amlogic"
    apply_unique_platform_identity(miner)
    assert miner.platform.board_target == ""
    assert miner.platform.board_family in ("", "unknown")
    assert "identity:dropped-marketing-board-target" in miner.platform.evidence
    assert "identity:dropped-model-family-guess" in miner.platform.evidence


def test_apply_clears_poisoned_s19k_marketing_target():
    from dcent_toolbox.core.device_capabilities import _canonicalize_known_target

    assert _canonicalize_known_target("Antminer S19k Pro") == ""
    # cd241cbff law: EXACT registered S19k image ids (am3-s19k/am3-s19kpro)
    # retain their own policy keys — only controller-only/legacy labels
    # (e.g. am3-aml-s19kpro) collapse to the amlogic-s19k controller class.
    assert _canonicalize_known_target("am3-s19k") == "am3-s19k"
    assert _canonicalize_known_target("am3-s19kpro") == "am3-s19kpro"
    assert _canonicalize_known_target("am3-aml-s19kpro") == "amlogic-s19k"
    assert _canonicalize_known_target("cv1835-s19kpro") == "cv1835-s19kpro"

    miner = _bitmain("Antminer S19k Pro")
    miner.platform.board_target = "Antminer S19k Pro"
    miner.platform.board_family = "amlogic"
    apply_unique_platform_identity(miner)
    assert miner.platform.board_target == ""
    assert miner.platform.board_target != "amlogic-s19k"
    assert miner.platform.board_family in ("", "unknown")
    assert "identity:dropped-marketing-board-target" in miner.platform.evidence


def test_miner_to_dict_does_not_copy_model_into_board_target():
    miner = _bitmain("Antminer S19j Pro")
    payload = miner.to_dict()
    assert payload["platform"]["board_target"] != "Antminer S19j Pro"
    assert payload["platform"]["board_target"] in ("", "unknown")


def test_apply_keeps_ssh_soc_amlogic_family_and_matches_capability_ladder():
    miner = _bitmain("Antminer S19j Pro")
    miner.platform.board_family = "amlogic"
    miner.platform.evidence.append("ssh:soc=amlogic")
    apply_unique_platform_identity(miner)
    assert miner.platform.board_family == "amlogic"
    assert miner.platform.board_target == "amlogic-s19j"
    assert miner.platform.board_target != miner.model


def test_apply_generic_zynq_soc_is_not_unique_am2():
    miner = _bitmain("Antminer S19j Pro")
    miner.platform.board_family = "am2"
    miner.platform.evidence.append("ssh:soc=zynq")
    apply_unique_platform_identity(miner)
    assert miner.platform.board_target == ""
    assert miner.platform.board_family in ("", "unknown")
    assert "identity:dropped-nonunique-soc-family" in miner.platform.evidence


def test_apply_s19k_ssh_amlogic_unique_picks_not_s21():
    miner = _bitmain("Antminer S19k Pro")
    miner.platform.board_family = "amlogic"
    miner.platform.evidence.append("ssh:soc=amlogic")
    apply_unique_platform_identity(miner)
    assert miner.platform.board_target == "amlogic-s19k"
    assert miner.platform.board_family == "amlogic"
    assert "s21" not in miner.platform.board_target


def test_apply_does_not_overwrite_catalog_target():
    miner = _bitmain("Antminer S19j Pro")
    miner.platform.board_target = "am2-s19jpro-zynq"
    miner.platform.board_family = "am2"
    apply_unique_platform_identity(miner)
    assert miner.platform.board_target == "am2-s19jpro-zynq"
    assert miner.platform.board_family == "am2"


def test_detect_row_s19j_pro_json_has_empty_board():
    miner = _bitmain("Antminer S19j Pro")
    _sync_platform_basics(miner)
    row = _detect_row(
        miner=miner,
        success=True,
        detect_state="firmware_detected",
        proof_scope="target_observed_firmware_detected",
        detail="",
    )
    assert row["board_target"] == ""
    assert row["board_family"] in ("", "unknown")
    assert "--yes" not in str(row)


def test_detect_row_s9_json_uses_catalog_id():
    miner = _bitmain("Antminer S9")
    _sync_platform_basics(miner)
    row = _detect_row(
        miner=miner,
        success=True,
        detect_state="firmware_detected",
        proof_scope="target_observed_firmware_detected",
        detail="",
    )
    assert row["board_target"] == "am1-s9"
    assert row["board_family"] == "am1"
    assert "--yes" not in str(row)
