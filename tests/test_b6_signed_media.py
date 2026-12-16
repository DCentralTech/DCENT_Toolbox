# SPDX-License-Identifier: GPL-3.0-only
import json
from pathlib import Path

import pytest
from dcent_toolbox.core import b6_signed_profile as profiles, b6_trial_media as media

TARGET = "am2-s21plus-hydro"
HV = TARGET + "-hv"
INPUT = dict(stock_sha256="ad8a695385bdd29a81975b5f8cefcc5a196546b9f825b7e5c5d5b92e937de53a",
             member_sha256="e604ab785fa68964a35011ea73cfbeb8e25daf83d7008899ac936ed1e0b20b8d",
             release="20261111", selector="H6HB70701", controller="Zynq",
             medium="liquid", engine="zynq-fifo", route="sd-trial")


def test_daemon_and_installed_toolbox_bind_the_same_rows():
    root = Path(__file__).resolve().parents[3]
    embedded = root / "projects/dcentos/dcentrald/dcentrald-api/src/b6_stock_profiles.json"
    assert profiles.stock_rows() == json.loads(embedded.read_bytes())


@pytest.mark.parametrize("target,selector", [(TARGET, "H6HB70701"), (HV, "H6HB70704")])
def test_stock_binding_checks_both_siblings(target, selector):
    claim = dict(INPUT, selector=selector)
    profiles.check_profile(target, claim)
    with pytest.raises(ValueError, match="profile differs"):
        profiles.check_profile(HV if target == TARGET else TARGET, claim)


def test_declined_trial_writes_nothing(tmp_path, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("decline must precede media access")
    monkeypatch.setattr(media.current_sd_copy, "inspect_for_copy", forbidden)
    result = media.trial_copy(TARGET, tmp_path / "source.img", tmp_path / "new",
                              selector="H6HB70701", version=None, channel="experimental",
                              acknowledged=False, dry_run=False)
    assert result["risk_warning"] and result["risk_acknowledged"] is False
    assert result["write_outcome"] == "not_attempted"
    assert not (tmp_path / "new").exists()


@pytest.mark.parametrize("changes,reason", [
    ({"selector": "H6HB70704"}, "profile differs"), ({"route": "persistent"}, "profile differs"),
    ({"engine": "bm1370-serial"}, "profile differs"), ({"controller": "AML"}, "profile differs"),
    ({"member_sha256": INPUT["stock_sha256"]}, "profile differs"), ({"added": False}, "profile fields"),
])
def test_one_fault_stock_evidence_cannot_install(changes, reason):
    with pytest.raises(ValueError, match=reason):
        profiles.check_profile(TARGET, {**INPUT, **changes})


def rehearsal_report():
    # Synthetic handoff from the media verifier; these tests exercise its caller.
    return dict(qualified_full_candidate=True, release_authentication_verified=True,
                independent_boot_and_root_verified=True, requires_sd_present=True,
                nand_writes=False, image_sha256="a" * 64,
                runtime_manifest=dict(manifest_profile="dcentos-runtime-image/v2",
                                      board_target=TARGET, channel="experimental",
                                      b6_mining=dict(INPUT)))


def test_copy_passes_the_verified_plan_to_readback(tmp_path, monkeypatch):
    plan = rehearsal_report()
    source, out = tmp_path / "signed.img", tmp_path / "out"
    copied = {"output_image": str(out / source.name)}
    monkeypatch.setattr(media.current_sd_copy, "inspect_for_copy", lambda *args, **kw: plan)

    def copy(path, board, *, output, version, channel, expected):
        assert (path, board, output, channel) == (source, TARGET, out, "experimental")
        assert version is None and expected is plan
        return copied

    def check(expected, actual):
        assert expected is plan and actual is copied
        return {"image_sha256": plan["image_sha256"]}

    monkeypatch.setattr(media.current_sd_copy, "copy_current_sd_media", copy)
    monkeypatch.setattr(media.current_sd_copy, "verify_copy", check)
    result = media.trial_copy(TARGET, source, out, selector=INPUT["selector"], version=None,
                              channel="experimental", acknowledged=True, dry_run=False)
    assert result["risk_acknowledged"] is True
    assert "no mining admission" in result["risk_warning"]
    assert result["readback_sha256"] == plan["image_sha256"]
    assert result["output_image_path"] == copied["output_image"]
    assert result["device_contact"] == "none"


@pytest.mark.parametrize("field,value", [
    ("release_authentication_verified", False), ("requires_sd_present", False), ("nand_writes", True),
    ("manifest_profile", "dcentos-runtime-image/v1"), ("board_target", HV), ("channel", "lab-preview"),
])
def test_media_refuses_changed_verifier_result_before_copy(tmp_path, monkeypatch, field, value):
    plan = rehearsal_report()
    record = plan["runtime_manifest"] if field in plan["runtime_manifest"] else plan
    record[field] = value
    monkeypatch.setattr(media.current_sd_copy, "inspect_for_copy", lambda *args, **kw: plan)
    def forbidden(*args, **kwargs):
        pytest.fail("invalid verification reached copy")
    monkeypatch.setattr(media.current_sd_copy, "copy_current_sd_media", forbidden)
    result = media.trial_copy(TARGET, tmp_path / "signed.img", tmp_path / "out",
                              selector=INPUT["selector"], version=None, channel="experimental",
                              acknowledged=True, dry_run=False)
    assert result["supported"] is False and result["write_outcome"] == "not_attempted"


def test_installed_channel_policy_matches_held_registry_and_refuses_unqualified_hydro():
    root = Path(__file__).resolve().parents[3]
    export = root / "projects/dcentos/docs/architecture/board_runtime_policy.json"
    bundled = root / "projects/dcent-toolbox/src/dcent_toolbox/data/board_runtime_policy.json"
    assert export.read_bytes() == bundled.read_bytes()
    assert not profiles.trial_channel_admitted(TARGET, "experimental")
    assert not profiles.trial_channel_admitted(HV, "lab-preview")

def test_failed_readback_preserves_the_copy_outcome(tmp_path, monkeypatch):
    plan = rehearsal_report()
    dest = tmp_path / "output/image.img"
    monkeypatch.setattr(media.current_sd_copy, "inspect_for_copy", lambda *args, **kw: plan)
    monkeypatch.setattr(media.current_sd_copy, "copy_current_sd_media",
                        lambda *args, **kw: {"output_image": str(dest)})
    monkeypatch.setattr(media.current_sd_copy, "verify_copy", lambda *args: {"image_sha256": "b" * 64})
    result = media.trial_copy(TARGET, tmp_path / "input", dest.parent, selector=INPUT["selector"],
                              version=None, channel="experimental", acknowledged=True, dry_run=False)
    assert result["sd_first_state"] == "write_refused"
    assert result["write_outcome"] == "destination_unverified"
    assert result["output_image_path"] == str(dest) and "readback_sha256" not in result
