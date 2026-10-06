"""BM1391 model names reach the generated SD route without granting writes."""
from pathlib import Path

import pytest

from dcent_toolbox.core import guided_install


@pytest.mark.parametrize("alias,target", [("s15", "am1-s15"), (" AM1-S15 ", "am1-s15"),
                                         ("T15", "am1-t15"), ("am1-t15", "am1-t15")])
def test_exact_bm1391_alias_reaches_own_sd_catalog_and_existing_guide(alias, target):
    row = guided_install.route_row_for_model(alias)
    assert row is not None and row.canonical_board_target == target
    assert row.train_name == target[4:]
    assert row.install_route == "sd_trial_boot_only" and row.executable_lane
    assert row.guide == "quickstart-bm1391-sd.md"
    guide = Path(__file__).resolve().parents[1]/"docs/guides"/row.guide
    assert "../BM1391_SD.md" in guide.read_text(encoding="utf-8")
    # Catalog naming never supersedes the live generated hardware matrix.
    verdict = guided_install.compat_verdict(alias)
    assert verdict.route_row == row
    assert guided_install.MATRIX_CITATION in verdict.citations
    assert verdict.state == "sd_media_allowed"
    assert verdict.matrix_row.storage_topology == "external_media_only"
    assert verdict.matrix_row.external_media_mode == "boot_only"
    assert verdict.matrix_row.external_media_maturity == "artifact_generated"
    assert verdict.matrix_row.external_media_authorization == "lab_only"
    assert verdict.matrix_row.external_media_write_allowed
    assert verdict.matrix_row.install_authorization == "denied"
    assert not verdict.matrix_row.public_beta_install
    assert not verdict.matrix_row.persistent_update_allowed


@pytest.mark.parametrize("alias", ["am1-s15-pro", "t15plus", "s15/../s9"])
def test_unlisted_bm1391_variant_or_path_is_not_relabelled(alias):
    assert guided_install.route_row_for_model(alias) is None


def test_bm1391_alias_cannot_bypass_missing_enablement_policy(monkeypatch):
    monkeypatch.setattr(guided_install, "_matrix_row_for", lambda row: (None, "fixture missing matrix policy"))
    verdict = guided_install.compat_verdict("am1-s15")
    assert verdict.state == "refused"
    assert verdict.reasons == ("fixture missing matrix policy",)
