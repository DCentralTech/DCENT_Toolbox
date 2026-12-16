"""Pure T15/S15 identity and media-guidance joins; no target/device contact."""
import pytest

from dcent_toolbox.core import bm1391_sd_media, current_native_release, installer
from dcent_toolbox.core.dcentos_install_matrix import policy_for
from dcent_toolbox.core.preflight import MinerState, detect_board_target, exact_t15_identity


@pytest.mark.parametrize("name", ["am1-t15", "T15", "Antminer T15", "Bitmain T15",
                                   "Bitmain Antminer T15", "  ANTMiner   T15  ", "am1_t15"])
def test_complete_t15_names_canonicalize_to_own_target(name):
    assert exact_t15_identity(name)
    assert installer._canonical_board_target(name) == "am1-t15"


@pytest.mark.parametrize("model,hwid", [("Antminer T15", "am1-t15"), ("T15", ""),
                                       ("Bitmain Antminer T15", ""), ("", "am1-t15"),
                                       ("", "am1_t15")])
def test_observed_am1_t15_model_or_exact_hwid_preserves_target(model, hwid):
    state = MinerState(arch="armv7l", soc="zynq", model=model, hwid=hwid, uio_count=14)
    assert detect_board_target(state) == "am1-t15"


@pytest.mark.parametrize("name", ["T150", "Antminer T15+", "am1-t15-future", "not-t15-model"])
def test_future_or_substring_product_cannot_borrow_t15_or_s15(name):
    assert not exact_t15_identity(name)
    assert installer._canonical_board_target(name) == "unknown"
    state = MinerState(arch="armv7l", soc="zynq", model=name, hwid=name, uio_count=14)
    assert detect_board_target(state) not in {"am1-t15", "am1-s15"}
    assert not installer._package_target_matches_detected(name, "am1-t15")


@pytest.mark.parametrize("target", ["am1-s15", "am1-t15"])
def test_self_package_match_and_separate_model_rejection(target):
    sibling = "am1-t15" if target == "am1-s15" else "am1-s15"
    assert installer._package_target_matches_detected(target, target)
    assert not installer._package_target_matches_detected(target, sibling)
    assert not installer._package_target_matches_detected(sibling, target)


@pytest.mark.parametrize("model,hwid", [("Antminer S15", "am1-s15"), ("S15", ""), ("", "am1-s15")])
def test_existing_s15_detection_and_canonicalization_unchanged(model, hwid):
    state = MinerState(arch="armv7l", soc="zynq", model=model, hwid=hwid, uio_count=14)
    assert detect_board_target(state) == "am1-s15"
    assert installer._canonical_board_target(model or hwid) == "am1-s15"


def test_t15_model_on_different_soc_does_not_select_am1_target():
    state = MinerState(arch="aarch64", soc="cv1835", model="Antminer T15", uio_count=0)
    assert detect_board_target(state) != "am1-t15"


@pytest.mark.parametrize("model,target", [("Antminer S15", "am1-s15"), ("Antminer T15", "am1-t15")])
def test_detected_sd_hint_keeps_exact_signed_media_target(model, target):
    detected = detect_board_target(MinerState(arch="armv7l", soc="zynq", model=model, hwid=target, uio_count=14))
    assert detected == target
    hint = installer.external_media_inspection_hint("am1", detected)
    assert f"--board-target {target} " in hint and "--dry-run" in hint
    other = "am1-t15" if target == "am1-s15" else "am1-s15"
    assert f"--board-target {other} " not in hint
    assert target in current_native_release.TARGETS and target in bm1391_sd_media.TARGETS
    assert installer.canonical_external_media_target(target) == target


def test_distinct_media_contracts_keep_existing_boot_only_lab_policy():
    assert bm1391_sd_media.DATA_UUIDS["am1-s15"] != bm1391_sd_media.DATA_UUIDS["am1-t15"]
    assert bm1391_sd_media.ENV_PINS["am1-s15"] != bm1391_sd_media.ENV_PINS["am1-t15"]
    assert bm1391_sd_media.CONFIG_PINS["am1-s15"] != bm1391_sd_media.CONFIG_PINS["am1-t15"]
    for target in ("am1-s15", "am1-t15"):
        row = policy_for(target)
        assert row.external_media_mode == "boot_only" and row.external_media_authorization == "lab_only"
        assert row.external_media_write_allowed
        assert not row.persistent_update_allowed and not row.public_beta_install
        assert row.install_authorization == "denied"
