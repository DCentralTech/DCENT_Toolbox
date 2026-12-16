"""Exact registered identity controls; no transport, device or writer calls."""

import pytest

from dcent_toolbox.core import installer
from dcent_toolbox.core.device_capabilities import DeviceObservation, build_capability_profile
from dcent_toolbox.core.miner import Miner
from dcent_toolbox.core.preflight import MinerState, detect_board_target, parse_miner_state
from dcent_toolbox.core.s21_variant_identity import exact_s21_variant_target


VARIANTS = [
    ("Antminer S21 (immersion)", "amlogic-s21imm"),
    ("Antminer S21 XP (immersion)", "amlogic-s21xpimm"),
    ("Antminer S21e Hydro", "amlogic-s21ehydro"),
]
BASES = ["amlogic-s21", "amlogic-s21pro", "amlogic-s21xp"]
PRIOR = [
    ("Antminer S21+", "amlogic-s21plus"),
    ("Antminer S21 Pro+", "amlogic-s21proplus"),
    ("Antminer S21++", "amlogic-s21plusplus"),
]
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
        pytest.fail("identity fixture attempted transport or writer I/O")

    for name in (
        "SSHSession", "http_get_json", "check_port", "write_target_sysupgrade",
        "write_amlogic_rootfs_window", "build_stage1", "build_install_env",
    ):
        monkeypatch.setattr(installer, name, forbidden)


@pytest.mark.parametrize("model,target", VARIANTS)
@pytest.mark.parametrize("stock_layout", [False, True])
def test_real_state_parser_keeps_exact_model_before_stock_layout(model, target, stock_layout):
    lines = ["SOC=amlogic", "ARCH=aarch64", "MODEL=" + model,
             "FW_TYPE=stock", "MTD_COUNT=" + ("7" if stock_layout else "0")]
    if stock_layout:
        lines.extend("MTD_LINE=" + line for line in MTD_LINES)
    state = parse_miner_state("\n".join(lines + ["GATHER_DONE", ""]))
    assert state.model == model
    assert detect_board_target(state) == target


@pytest.mark.parametrize("model,target", VARIANTS)
@pytest.mark.parametrize("stock_layout", [False, True])
def test_exact_hwid_survives_case_space_and_stock_layout(model, target, stock_layout):
    state = MinerState(soc="amlogic", arch="aarch64", hwid="  " + target.upper() + "  ",
                       model="Antminer S21", mtd_count=7 if stock_layout else 0,
                       mtd_lines=MTD_LINES if stock_layout else [])
    assert detect_board_target(state) == target


@pytest.mark.parametrize("model,target", VARIANTS)
@pytest.mark.parametrize("soc", ["zynq", "cv1835", "am335x"])
def test_non_amlogic_controller_does_not_become_registered_variant(model, target, soc):
    state = MinerState(soc=soc, arch="armv7l", model=model)
    assert detect_board_target(state) != target
    profile = build_capability_profile(DeviceObservation(model=model, soc=soc))
    assert profile.board_target != target
    assert profile.board_family != "amlogic"


@pytest.mark.parametrize("model,target", VARIANTS)
@pytest.mark.parametrize("soc", ["", "unknown", "zynq"])
def test_aarch64_marketing_model_without_aml_corroboration_is_unknown(model, target, soc):
    assert detect_board_target(MinerState(soc=soc, arch="aarch64", model=model)) == "unknown"


@pytest.mark.parametrize("model,target", VARIANTS)
@pytest.mark.parametrize("soc", ["", "unknown"])
def test_exact_qualified_hwid_without_marketing_alias_can_supply_identity(model, target, soc):
    assert detect_board_target(MinerState(arch="aarch64", hwid=target, soc=soc)) == target


@pytest.mark.parametrize("model,target", VARIANTS)
def test_conflicting_exact_keys_are_not_arbitrarily_selected(model, target):
    other = next(value for _name, value in VARIANTS if value != target)
    assert detect_board_target(MinerState(soc="amlogic", model=model, hwid=other)) == "unknown"
    assert detect_board_target(MinerState(soc="amlogic", model=model,
                                         hwid="amlogic-s21plus")) == "unknown"


@pytest.mark.parametrize("model,target", VARIANTS)
def test_same_target_matching_and_exact_helper_case_space(model, target):
    for value in (target.upper(), "  " + target + "  "):
        assert exact_s21_variant_target(value) == target
        assert installer._canonical_board_target(value) == target
        assert installer._package_target_matches_detected(value, target)
        assert installer._package_target_matches_detected(target, value)
    assert exact_s21_variant_target("  " + model.upper() + "  ") == target
    assert installer._canonical_board_target(model) == "unknown"


@pytest.mark.parametrize("model,target", VARIANTS)
@pytest.mark.parametrize("other", BASES + [value for _name, value in VARIANTS + PRIOR])
def test_all_distinct_base_or_registered_packages_mismatch_both_directions(model, target, other):
    expected = target == other
    assert installer._package_target_matches_detected(target, other) is expected
    assert installer._package_target_matches_detected(other, target) is expected


@pytest.mark.parametrize("model,target", VARIANTS)
def test_product_discriminators_and_existing_policy_keep_denied_identity(model, target):
    for value in (model, target):
        assert installer._amlogic_product_hint(value) == target.removeprefix("amlogic-")
        assert installer._amlogic_product_family_hint(value) == target.removeprefix("amlogic-")
    plan = installer.InstallPlan(miner=Miner(ip="192.0.2.71"), board_target=target,
                                 source_firmware="stock",
                                 method=installer.InstallMethod.AMLOGIC_ROOTFS_WINDOW)
    policy = installer._policy_row_for_plan(plan)
    assert policy.board_target == target
    assert policy.install_authorization == "denied"
    assert policy.persistent_update_allowed is False
    assert installer._persistent_policy_block(plan).startswith("Exact target policy:")


@pytest.mark.parametrize("model,target", VARIANTS)
def test_absent_capability_catalog_does_not_borrow_base_or_admit_writes(model, target):
    profile = build_capability_profile(DeviceObservation(model=model, board_target=target,
                                                        soc="amlogic"))
    assert profile.board_target not in BASES
    assert profile.customer_writable is not True
    assert profile.flash_allowed is not True


@pytest.mark.parametrize("value", [
    "S21 Immersion future", "S21 XP (immersion) future", "S21e Hydro future",
    "S21 Hydro", "S21 Pro Hydro", "S21 XP Hydro", "S21+ Hydro",
    "amlogic-s21imm-future", "amlogic-s21xpimm-future", "cv1835-s21imm",
])
def test_no_fuzzy_hydro_future_or_cross_controller_aliases(value):
    assert exact_s21_variant_target(value) == ""


@pytest.mark.parametrize("model,target", PRIOR + [
    ("Antminer S21", "amlogic-s21"),
    ("Antminer S21 Pro", "amlogic-s21pro"),
    ("Antminer S21 XP", "amlogic-s21xp"),
    ("Antminer S9", "am1-s9"),
    ("Antminer S19k Pro", "amlogic-s19k"),
])
def test_previous_variants_base_pro_xp_am1_and_s19k_unchanged(model, target):
    soc = "zynq" if target.startswith("am1-") else "amlogic"
    assert detect_board_target(MinerState(model=model, soc=soc)) == target
    assert installer._canonical_board_target(target) == target


@pytest.mark.parametrize("model,target", VARIANTS + PRIOR)
@pytest.mark.parametrize("soc", ["zynq", "xilinx", "0x2", "0x3", "cv1835", "am335x", "stm32mp157"])
@pytest.mark.parametrize("stock_layout", [False, True])
def test_concrete_controller_conflict_refuses_exact_key_even_with_aarch64(model, target, soc, stock_layout):
    state = MinerState(soc=soc, arch="aarch64", model=model, hwid=target,
                       mtd_count=7 if stock_layout else 0,
                       mtd_lines=MTD_LINES if stock_layout else [])
    assert not detect_board_target(state).startswith("amlogic-")
