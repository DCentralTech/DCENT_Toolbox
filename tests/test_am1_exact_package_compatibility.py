"""Pure AM1 identity/policy regressions; no installer execution or device I/O."""
import pytest

from dcent_toolbox.core import installer
from dcent_toolbox.core.miner import Miner


@pytest.fixture(autouse=True)
def forbid_installer_io(monkeypatch):
    def denied(*_args, **_kwargs):
        pytest.fail("pure identity/policy control attempted installer I/O")

    for name in ("SSHSession", "http_get_json", "check_port", "write_target_sysupgrade",
                 "write_amlogic_rootfs_window", "build_stage1", "build_install_env"):
        monkeypatch.setattr(installer, name, denied)


@pytest.mark.parametrize("name,target", [
    ("am1-s9d", "am1-s9d"),
    ("AM1-S9D", "am1-s9d"),
    ("  am1-s9d  ", "am1-s9d"),
    ("am1-s9-hydro", "am1-s9-hydro"),
    ("AM1-S9-HYDRO", "am1-s9-hydro"),
    ("  am1-s9-hydro  ", "am1-s9-hydro"),
])
def test_exact_registered_targets_keep_their_identity(name, target):
    assert installer._canonical_board_target(name) == target


@pytest.mark.parametrize("manifest,detected", [
    ("am1-s9", "am1-s9d"),
    ("am1-s9d", "am1-s9"),
    ("am1-s9", "am1-s9-hydro"),
    ("am1-s9-hydro", "am1-s9"),
    ("am1-s9d", "am1-s9-hydro"),
    ("am1-s9-hydro", "am1-s9d"),
    ("  AM1-S9  ", "  AM1-S9D  "),
    ("  AM1-S9-HYDRO  ", "  AM1-S9  "),
])
def test_distinct_registered_targets_do_not_match_packages(manifest, detected):
    assert not installer._package_target_matches_detected(manifest, detected)


@pytest.mark.parametrize("manifest,detected", [
    ("am1-s9d", "am1-s9d"),
    ("am1-s9-hydro", "am1-s9-hydro"),
    ("  AM1-S9D  ", "am1-s9d"),
    ("am1-s9-hydro", "  AM1-S9-HYDRO  "),
])
def test_same_target_package_matching_still_works(manifest, detected):
    assert installer._package_target_matches_detected(manifest, detected)


@pytest.mark.parametrize("name", ["am1-s9", "am1-s9i", "am1-s9j", "Antminer S9i", "S9j"])
def test_existing_classic_alias_semantics_are_unchanged(name):
    assert installer._canonical_board_target(name) == "am1-s9"
    assert installer._package_target_matches_detected(name, "am1-s9")
    assert installer._package_target_matches_detected("am1-s9", name)


@pytest.mark.parametrize("name,target", [
    ("am1-s9se", "am1-s9se"),
    ("S9 SE", "am1-s9se"),
    ("am1-s9k", "am1-s9k"),
    ("S9k", "am1-s9k"),
])
def test_existing_se_and_k_identity_semantics_are_unchanged(name, target):
    assert installer._canonical_board_target(name) == target
    assert installer._package_target_matches_detected(name, target)
    assert not installer._package_target_matches_detected(name, "am1-s9")
    assert not installer._package_target_matches_detected("am1-s9", name)


@pytest.mark.parametrize("target", ["am1-s9d", "am1-s9-hydro"])
def test_base_fact_does_not_match_distinct_target(target):
    fact = installer.InstallSupportFact(
        source_firmware="braiinsos", board_family="am1", board_target="am1-s9",
        route_id="TEST-pure-base-target-fact", planner_outcome="supported",
        install_method=installer.InstallMethod.UBI_CREATE_INACTIVE.value,
    )
    assert installer._install_fact_target_matches_detected(fact, "am1-s9")
    assert not installer._install_fact_target_matches_detected(
        fact, installer._canonical_board_target(target)
    )


@pytest.mark.parametrize("name,target", [
    ("am1-s9d", "am1-s9d"),
    ("  AM1-S9D  ", "am1-s9d"),
    ("am1-s9-hydro", "am1-s9-hydro"),
    ("  AM1-S9-HYDRO  ", "am1-s9-hydro"),
])
def test_actual_exact_denied_policy_remains_in_force(name, target):
    plan = installer.InstallPlan(
        miner=Miner(ip="192.0.2.1"), method=installer.InstallMethod.UBI_CREATE_INACTIVE,
        source_firmware="braiinsos", board_family="am1", board_target=name,
    )
    row = installer._policy_row_for_plan(plan, strict=True)
    assert row.board_target == target
    assert row.install_authorization == "denied"
    assert not row.persistent_update_allowed
    assert not row.external_media_write_allowed
    assert not row.public_beta_install
    message = installer._persistent_policy_block(plan)
    assert message == f"Exact target policy: persistent installation is not enabled for {target}."
    installer._apply_persistent_policy_gate(plan)
    installer._apply_persistent_policy_gate(plan)
    assert plan.blockers == [message]
    plan.execution_mode = "runtime_only"
    assert installer._persistent_policy_block(plan) == ""
