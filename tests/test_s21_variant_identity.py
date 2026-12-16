"""Authored identity fixtures only; no transport, archive or writer execution."""

import pytest

from dcent_toolbox.core import installer
from dcent_toolbox.core.board_catalog import lookup_board
from dcent_toolbox.core.device_capabilities import (
    DeviceObservation,
    apply_unique_platform_identity,
    build_capability_profile,
    observations_from_miner,
)
from dcent_toolbox.core.miner import FirmwareType, Miner, MinerMake, PlatformProfile
from dcent_toolbox.core.preflight import MinerState, detect_board_target, parse_miner_state
from dcent_toolbox.core.s21_variant_identity import exact_s21_variant_target


VARIANTS = [
    ("Antminer S21+", "amlogic-s21plus"),
    ("Antminer S21 Pro+", "amlogic-s21proplus"),
    ("Antminer S21++", "amlogic-s21plusplus"),
]
BASES = ["amlogic-s21", "amlogic-s21pro", "amlogic-s21xp"]
MTD_LINES = [
    'mtd0: 00400000 00020000 "bootloader"',
    'mtd1: 00400000 00020000 "tpl"',
    'mtd2: 00400000 00020000 "misc"',
    'mtd3: 02000000 00020000 "recovery"',
    'mtd4: 02000000 00020000 "boot"',
    'mtd5: 00400000 00020000 "config"',
    'mtd6: 08000000 00020000 "nvdata"',
]


@pytest.fixture(autouse=True)
def forbid_installer_io(monkeypatch):
    def forbidden(*_args, **_kwargs):
        pytest.fail("identity/policy fixture attempted installer I/O")

    for name in (
        "SSHSession", "http_get_json", "check_port", "write_target_sysupgrade",
        "write_amlogic_rootfs_window", "build_stage1", "build_install_env",
    ):
        monkeypatch.setattr(installer, name, forbidden)


@pytest.mark.parametrize("model,target", VARIANTS)
@pytest.mark.parametrize("stock_layout", [False, True])
def test_actual_state_parser_preserves_variant_before_stock_layout(model, target, stock_layout):
    lines = ["ARCH=aarch64", "SOC=amlogic", "FW_TYPE=stock", "FW_VER=2026-authored",
             "MODEL=" + model, "MTD_COUNT=" + ("7" if stock_layout else "0")]
    if stock_layout:
        lines.extend("MTD_LINE=" + line for line in MTD_LINES)
    state = parse_miner_state("\n".join(lines + ["GATHER_DONE", ""]))
    assert state.model == model
    assert state.firmware_version == "2026-authored"
    assert detect_board_target(state) == target


@pytest.mark.parametrize("model,target", VARIANTS)
def test_braiins_model_fallback_uses_same_exact_variant(model, target):
    state = MinerState(soc="amlogic", bosminer_detected_model=model)
    assert detect_board_target(state) == target


@pytest.mark.parametrize("model,target", VARIANTS)
@pytest.mark.parametrize("soc", ["zynq", "cv1835", "am335x"])
def test_non_amlogic_controller_does_not_become_variant(model, target, soc):
    assert detect_board_target(MinerState(model=model, soc=soc, arch="armv7l")) != target
    profile = build_capability_profile(DeviceObservation(model=model, soc=soc))
    assert profile.board_target != target
    assert profile.board_family != "amlogic"


@pytest.mark.parametrize("model,target", VARIANTS)
def test_model_alone_does_not_choose_amlogic_controller(model, target):
    profile = build_capability_profile(DeviceObservation(model=model))
    assert profile.board_target == ""
    assert profile.board_family != "amlogic"
    miner = Miner(ip="192.0.2.50", make=MinerMake.BITMAIN, model=model,
                  platform=PlatformProfile())
    apply_unique_platform_identity(miner)
    assert miner.platform.board_target != target
    assert miner.platform.board_family != "amlogic"


@pytest.mark.parametrize("model,target", VARIANTS)
@pytest.mark.parametrize("soc", ["", "unknown", "zynq"])
def test_aarch64_alone_does_not_prove_variant_controller(model, target, soc):
    assert detect_board_target(MinerState(model=model, soc=soc, arch="aarch64")) == "unknown"


@pytest.mark.parametrize("model,target", VARIANTS)
def test_explicit_controller_qualified_hwid_preserves_exact_key(model, target):
    assert detect_board_target(MinerState(model=model, hwid=target, arch="aarch64")) == target


@pytest.mark.parametrize("model,target", VARIANTS)
def test_controller_observation_writer_profile_and_wire_preserve_identity(model, target):
    miner = Miner(ip="192.0.2.50", make=MinerMake.BITMAIN, model=model,
                  firmware=FirmwareType.STOCK_BITMAIN,
                  platform=PlatformProfile(evidence=["ssh:soc=amlogic"]))
    apply_unique_platform_identity(miner)
    assert miner.platform.board_target == target
    assert miner.platform.board_family == "amlogic"
    observation = observations_from_miner(miner)
    assert observation.to_dict()["board_target"] == target
    profile = build_capability_profile(observation)
    assert profile.board_target == target
    assert profile.compatible_dcentos_targets == (target,)
    assert profile.customer_writable is not True
    assert profile.flash_allowed is not True


@pytest.mark.parametrize("model,target", VARIANTS)
def test_exact_key_case_space_and_same_package_match(model, target):
    for spelling in (target, target.upper(), "  " + target + "  "):
        assert installer._canonical_board_target(spelling) == target
        assert installer._package_target_matches_detected(spelling, target)
        assert installer._package_target_matches_detected(target, spelling)
    # A marketing name carries no controller-qualified package identity.
    assert installer._canonical_board_target(model) == "unknown"
    assert not installer._package_target_matches_detected(model, "amlogic-s21")


@pytest.mark.parametrize("model,target", VARIANTS)
@pytest.mark.parametrize("other", BASES + [target for _model, target in VARIANTS])
def test_every_distinct_base_pro_xp_or_variant_package_mismatches(model, target, other):
    expected = target == other
    assert installer._package_target_matches_detected(target, other) is expected
    assert installer._package_target_matches_detected(other, target) is expected


@pytest.mark.parametrize("model,target", VARIANTS)
def test_both_amlogic_product_discriminators_keep_variant(model, target):
    for value in (model, target):
        assert installer._amlogic_product_hint(value) == target.removeprefix("amlogic-")
        assert installer._amlogic_product_family_hint(value) == target.removeprefix("amlogic-")


@pytest.mark.parametrize("model,target", VARIANTS)
def test_exact_existing_denied_policy_is_not_replaced_by_base(model, target):
    descriptor = lookup_board(target)
    assert descriptor is not None and descriptor.board_family == "amlogic"
    assert descriptor.installable is False
    plan = installer.InstallPlan(
        miner=Miner(ip="192.0.2.50"), board_target=target, source_firmware="stock",
        method=installer.InstallMethod.AMLOGIC_ROOTFS_WINDOW,
    )
    policy = installer._policy_row_for_plan(plan)
    assert policy.board_target == target
    assert policy.install_authorization == "denied"
    assert installer._persistent_policy_block(plan).startswith("Exact target policy:")


@pytest.mark.parametrize("target", ["amlogic-s21proplus", "amlogic-s21plusplus"])
def test_new_diagnostic_rows_inherit_no_hardware_or_transport_metadata(target):
    row = lookup_board(target)
    assert row.sources == ("noninstallable-evidence",)
    assert row.asic_chips == ()
    assert row.control_board_families == ()
    assert row.product_families == ()
    assert row.source_firmwares == ()
    assert row.representative_models == ()
    assert row.generation == ""
    assert row.installable is False


@pytest.mark.parametrize("value", [
    "S21 XP", "S21 Pro", "S21", "S21+ Hydro", "S21++ Hydro", "S21 Pro+ Hydro",
    "S21+++", "S21 Pro++", "S21+ unknown", "cv1835-s21plus", "am2-s21plus",
])
def test_exact_parser_does_not_invent_additional_aliases(value):
    assert exact_s21_variant_target(value) == ""


@pytest.mark.parametrize("model,target", VARIANTS)
def test_exact_parser_accepts_case_and_outer_whitespace(model, target):
    assert exact_s21_variant_target("  " + model.upper() + "  ") == target
    assert exact_s21_variant_target(target.upper()) == target


def test_conflicting_exact_model_and_hwid_are_not_arbitrarily_selected():
    state = MinerState(soc="amlogic", model="Antminer S21+", hwid="amlogic-s21plusplus")
    assert detect_board_target(state) == "unknown"


@pytest.mark.parametrize("model,target", [
    ("Antminer S21", "amlogic-s21"),
    ("Antminer S21 Pro", "amlogic-s21pro"),
    ("Antminer S21 XP", "amlogic-s21xp"),
])
def test_existing_base_pro_xp_behavior_is_unchanged(model, target):
    assert detect_board_target(MinerState(model=model, soc="amlogic")) == target
    assert installer._canonical_board_target(target) == target
    assert installer._amlogic_product_family_hint(model) == target.removeprefix("amlogic-")
