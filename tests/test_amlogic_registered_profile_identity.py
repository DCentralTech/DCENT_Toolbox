"""Real installer identity/package/policy consumers; no device or flash execution.

Model geometry and policy data remain in their existing registries. These
regressions prevent exact A126 and XP+ profiles borrowing a base identity.
"""
import pytest

from dcent_toolbox.core import installer
from dcent_toolbox.core.miner import Miner


A = "am3-s19jproa"
XP_PLUS = "am3-s19xp-plus"


@pytest.fixture(autouse=True)
def forbid_installer_io(monkeypatch):
    def denied(*_args, **_kwargs):
        pytest.fail("pure registered-profile test attempted installer I/O")

    for name in ("SSHSession", "http_get_json", "check_port", "write_target_sysupgrade",
                 "write_amlogic_rootfs_window", "build_stage1", "build_install_env"):
        monkeypatch.setattr(installer, name, denied)


@pytest.mark.parametrize("name,target", [
    ("am3-s19jproa", A), ("am3-aml-s19jproa", A), ("amlogic-s19jproa", A),
    ("am3-s19xp-plus", XP_PLUS), ("amlogic-s19xp-plus", XP_PLUS), ("amlogic-s19xpplus", XP_PLUS),
    ("  AM3-S19JPROA  ", A), ("  AM3-S19XP-PLUS  ", XP_PLUS),
])
def test_registered_exact_profiles_and_explicit_aliases_keep_identity(name, target):
    assert installer._canonical_board_target(name) == target


@pytest.mark.parametrize("alias,target", [
    ("am3-s19jproa", A), ("am3-aml-s19jproa", A), ("amlogic-s19jproa", A),
    ("am3-s19xp-plus", XP_PLUS), ("amlogic-s19xp-plus", XP_PLUS), ("amlogic-s19xpplus", XP_PLUS),
])
def test_same_profile_packages_still_match_in_both_directions(alias, target):
    assert installer._package_target_matches_detected(alias, target)
    assert installer._package_target_matches_detected(target, alias)


@pytest.mark.parametrize("exact,base", [
    (A, "am3-s19jpro-aml"), ("amlogic-s19jproa", "amlogic-s19j"),
    ("am3-aml-s19jproa", "amlogic-s19jpro"),
    (XP_PLUS, "am3-s19xp"), ("amlogic-s19xp-plus", "amlogic-s19xp"),
    ("amlogic-s19xpplus", "am3-s19xp"),
])
def test_a_versus_classic_and_xp_plus_versus_xp_do_not_cross_match(exact, base):
    assert not installer._package_target_matches_detected(exact, base)
    assert not installer._package_target_matches_detected(base, exact)


def _plan(target):
    return installer.InstallPlan(
        miner=Miner(ip="192.0.2.71"), source_firmware="stock", board_family="amlogic",
        board_target=target, method=installer.InstallMethod.AMLOGIC_ROOTFS_WINDOW,
    )


@pytest.mark.parametrize("alias,target", [
    ("am3-s19jproa", A), ("am3-aml-s19jproa", A), ("amlogic-s19jproa", A),
    ("am3-s19xp-plus", XP_PLUS), ("amlogic-s19xp-plus", XP_PLUS), ("amlogic-s19xpplus", XP_PLUS),
    ("  AM3-S19JPROA  ", A), ("  AM3-S19XP-PLUS  ", XP_PLUS),
])
def test_real_bundled_policy_selects_the_exact_profile_for_target_and_alias(alias, target):
    row = installer._policy_row_for_plan(_plan(alias), strict=True)
    expected = installer.policy_for(target, installer.load_enablement_matrix())
    assert row == expected
    assert row.board_target == target
    assert row.transport == "serial"
    assert row.install_authorization == "denied"
    assert not row.persistent_update_allowed
    assert not row.external_media_write_allowed
    assert not row.public_beta_install


@pytest.mark.parametrize("alias,target", [
    ("am3-s19jproa", A), ("am3-aml-s19jproa", A), ("amlogic-s19jproa", A),
    ("am3-s19xp-plus", XP_PLUS), ("amlogic-s19xp-plus", XP_PLUS), ("amlogic-s19xpplus", XP_PLUS),
])
def test_existing_policy_custody_is_preserved_without_rewriting_the_observed_target(alias, target):
    plan = _plan(alias)
    expected = f"Exact target policy: persistent installation is not enabled for {target}."
    assert installer._persistent_policy_block(plan) == expected
    installer._apply_persistent_policy_gate(plan)
    installer._apply_persistent_policy_gate(plan)
    assert plan.board_target == alias
    assert plan.blockers == [expected]
    plan.execution_mode = "runtime_only"
    assert installer._persistent_policy_block(plan) == ""


@pytest.mark.parametrize("alias,canonical,policy_target", [
    ("am3-s19jpro-aml", "amlogic-s19j", "am3-s19jpro-aml"),
    ("amlogic-s19jpro", "amlogic-s19j", "am3-s19jpro-aml"),
    ("am3-s19xp", "amlogic-s19xp", "am3-s19xp"),
    ("amlogic-s19xp", "amlogic-s19xp", "am3-s19xp"),
    ("am3-s19jproplus", "amlogic-s19jproplus", "am3-s19jproplus"),
    ("amlogic-s19jproplus", "amlogic-s19jproplus", "am3-s19jproplus"),
])
def test_existing_classic_xp_and_plus120_aliases_keep_package_and_policy_behavior(alias, canonical, policy_target):
    assert installer._canonical_board_target(alias) == canonical
    assert installer._package_target_matches_detected(alias, canonical)
    assert installer._package_target_matches_detected(canonical, alias)
    assert installer._policy_row_for_plan(_plan(alias), strict=True).board_target == policy_target


@pytest.mark.parametrize("target,sibling", [
    (A, "am3-s19jproplus"), (XP_PLUS, "am2-s19xp-plus-hydro"),
])
def test_adjacent_plus120_and_hydro_profiles_remain_distinct(target, sibling):
    assert not installer._package_target_matches_detected(target, sibling)
    assert not installer._package_target_matches_detected(sibling, target)


@pytest.mark.parametrize("target,base", [(A, "amlogic-s19j"), (XP_PLUS, "amlogic-s19xp")])
def test_existing_fact_target_consumer_cannot_borrow_a_base_profile(target, base):
    # This is pure original premise data, not a signed package or install grant.
    fact = installer.InstallSupportFact(
        source_firmware="stock", board_family="amlogic", board_target=base,
        route_id="TEST-base-profile", planner_outcome="supported",
        install_method=installer.InstallMethod.AMLOGIC_ROOTFS_WINDOW.value,
    )
    assert installer._install_fact_target_matches_detected(fact, installer._canonical_board_target(base))
    assert not installer._install_fact_target_matches_detected(fact, installer._canonical_board_target(target))


@pytest.mark.parametrize("manifest", [
    A, "am3-aml-s19jproa", "amlogic-s19jproa",
    XP_PLUS, "amlogic-s19xp-plus", "amlogic-s19xpplus",
])
def test_existing_coarse_stock_layout_package_exception_is_preserved_without_identity_claim(manifest):
    # The existing exception accepts an intended exact package with a coarse
    # detected layout. It is not an observed-model or installation authority.
    assert installer._package_target_matches_detected(manifest, "amlogic-stock")
    assert not installer._package_target_matches_detected("amlogic-stock", manifest)
    assert installer._policy_row_for_plan(_plan(manifest), strict=True).install_authorization == "denied"
