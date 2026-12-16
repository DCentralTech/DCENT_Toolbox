# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Tests for the known-good SD recovery-media producer (rank 39).

Covers: the source-contract ban on device-writing mechanisms, the
NOT-MAPPED refusal (negative test), no-held-media Zynq refusal, the
device-output-path refusal, produce happy path (verbatim copy + manifest),
fail-closed on hash mismatch, source-missing, and offline verify + tamper
detection. Refusal guards are mutation-checked (they must discriminate,
not blanket-refuse).
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

import pytest

from dcent_toolbox.core import recovery_media as rm
from dcent_toolbox.core.recovery_media import (
    BRAIINS_AM2_S17_SD_REPO_REL_PATH,
    BRAIINS_AM2_S17_SD_SHA256,
    BRAIINS_AM2_S17_SD_SIZE,
    RECOVERY_MEDIA_SPECS,
    EXTRA_ZYNQ_MEDIA_SPECS,
    RecoveryComponent,
    RecoveryMediaOutcome,
    RecoveryMediaSpec,
    VerifyOutcome,
    produce_recovery_media,
    verify_recovery_media,
)
from dcent_toolbox.core.vnish_sd_builder import VNISH_BATCH_REL_ROOT


# --- test fixtures: a tiny synthesized donor + matching spec ---------------

_DONOR_REL = "test-xil-v1.2.6/awesome-test-xil-sd-v1.2.6-install.img"
_DONOR_BODY = b"DCENT-RECOVERY-MEDIA-FIXTURE\x55\xaa" * 64


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _stage_donor(tmp_path: Path, body: bytes = _DONOR_BODY) -> Path:
    """Create a fake repo_root with the donor at the expected batch rel-path."""
    donor = tmp_path / VNISH_BATCH_REL_ROOT / _DONOR_REL
    donor.parent.mkdir(parents=True, exist_ok=True)
    donor.write_bytes(body)
    return donor


def _test_specs(body: bytes = _DONOR_BODY) -> dict[str, RecoveryMediaSpec]:
    return {
        "test-target": RecoveryMediaSpec(
            board_target="test-target",
            sku="test-xil",
            family="zynq",
            image_rel_path=_DONOR_REL,
            image_sha256=_sha256(body),
            image_size=len(body),
            contained=(RecoveryComponent(name="boot.bin", sha256="deadbeef"),),
            rank38_followable=True,
            recovery_maturity_claim="evidence_only",
            note="synthesized fixture",
        )
    }


# ----------------------------------------------------------------------
# 1. Source-contract: NO device-writing mechanism in the module.
# ----------------------------------------------------------------------

# Active device-WRITE mechanisms and the raw-writer module. Recognising a
# device path in order to REFUSE it (the _DEVICE_PATH_MARKERS strings) is the
# opposite of writing one and is intentionally not in this list.
_BANNED_DEVICE_WRITE_TOKENS = (
    "sdcard_writer",
    "write_sdcard",
    "diskpart",
    "nandwrite",
    "flash_erase",
    "DeviceIoControl",
    "win32file",
    "CreateFileW",
    "O_DIRECT",
    "O_WRONLY",
    "losetup",
    "mkfs",
    "dd if=",
    "\\\\.\\PhysicalDrive",  # the WRITE-target form (guard uses lowercased 'physicaldrive' for refusal)
)


def _module_source() -> str:
    return Path(rm.__file__).read_text(encoding="utf-8")


def test_source_contract_bans_device_write_mechanisms() -> None:
    src = _module_source()
    for token in _BANNED_DEVICE_WRITE_TOKENS:
        assert token not in src, (
            f"recovery_media.py must not reference device-write mechanism {token!r} "
            "— the producer must never open/write a physical block device."
        )


def test_source_contract_does_not_import_the_raw_writer() -> None:
    src = _module_source()
    assert "import" in src  # sanity
    assert "sdcard_writer" not in src
    assert "from dcent_toolbox.core.sdcard_writer" not in src


# ----------------------------------------------------------------------
# 2. NOT-MAPPED refusal (negative test) + mutation-check.
# ----------------------------------------------------------------------


@pytest.mark.parametrize(
    "target,family",
    [
        ("am3-s21", "amlogic"),
        ("am3-s19k", "amlogic"),
        ("am3-s19jpro-aml", "amlogic"),
        ("cv1835-s19jpro", "cvitek"),
        ("bcb100-s19jpro", "stm32mp15"),
    ],
)
def test_unmapped_family_refuses(tmp_path: Path, target: str, family: str) -> None:
    res = produce_recovery_media(target, tmp_path / "out.img")
    assert res.outcome == RecoveryMediaOutcome.REFUSED_NOT_MAPPED.value
    assert not res.supported
    assert res.family == family
    assert not (tmp_path / "out.img").exists()  # nothing emitted


@pytest.mark.parametrize("target", ["am3-s21", "amlogic-s21"])
def test_exact_s21_points_to_signed_management_media_verification(tmp_path: Path, target: str) -> None:
    output = tmp_path / "recovery.img"
    result = produce_recovery_media(target, output)

    assert result.board_target == "am3-s21"
    assert result.outcome == RecoveryMediaOutcome.REFUSED_NOT_MAPPED.value
    assert not result.supported
    assert "pinned verbatim" in result.message
    assert "dcent sdcard install --board-target am3-s21 --payload <image.img> --dry-run" in result.detail
    assert ".img.sig" in result.detail
    assert "Physical boot remains unqualified" in result.detail
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("target", ["am3-s21pro", "amlogic-s21xp", "am3-s19k", "s21-hydro-xil"])
def test_s21_management_media_guidance_is_exact(tmp_path: Path, target: str) -> None:
    result = produce_recovery_media(target, None, repo_root=tmp_path)

    assert "sdcard install --board-target am3-s21" not in result.detail


def test_unmapped_refusal_mutation_check_mapped_family_is_not_refused(
    tmp_path: Path,
) -> None:
    """The NOT-MAPPED guard must DISCRIMINATE: a producible zynq target must
    NOT hit the NOT-MAPPED branch (else the guard is a blanket refusal)."""
    _stage_donor(tmp_path)
    res = produce_recovery_media(
        "test-target", None, repo_root=tmp_path, specs=_test_specs()
    )
    assert res.outcome != RecoveryMediaOutcome.REFUSED_NOT_MAPPED.value


# ----------------------------------------------------------------------
# 3. Zynq targets with no exact held raw-image spec remain refused.
# ----------------------------------------------------------------------


@pytest.mark.parametrize("target", ["am1-s9d"])
def test_zynq_without_held_media_refuses(tmp_path: Path, target: str) -> None:
    res = produce_recovery_media(target, tmp_path / "out.img")
    assert res.outcome == RecoveryMediaOutcome.REFUSED_NO_HELD_MEDIA.value
    assert res.family == "zynq"
    assert not (tmp_path / "out.img").exists()


def test_beaglebone_refers_to_existing_sd_payload_path(tmp_path: Path) -> None:
    res = produce_recovery_media("am3-bb-s19jpro", tmp_path / "out.img")
    assert res.outcome == RecoveryMediaOutcome.REFUSED_HANDLED_ELSEWHERE.value


def test_unknown_target_refuses(tmp_path: Path) -> None:
    res = produce_recovery_media("nonsense-target", tmp_path / "out.img")
    assert res.outcome == RecoveryMediaOutcome.UNKNOWN_TARGET.value


# ----------------------------------------------------------------------
# 4. Device-output-path refusal + mutation-check.
# ----------------------------------------------------------------------


@pytest.mark.parametrize(
    "device",
    [
        "/dev/sdb",
        "/dev/rdisk3",
        "\\\\.\\PhysicalDrive2",
        "\\\\?\\Volume{abc}",
    ],
)
def test_device_output_path_refused(tmp_path: Path, device: str) -> None:
    _stage_donor(tmp_path)
    res = produce_recovery_media(
        "test-target", Path(device), repo_root=tmp_path, specs=_test_specs()
    )
    assert res.outcome == RecoveryMediaOutcome.REFUSED_DEVICE_PATH.value
    assert res.block_device_write == "none"


def test_device_guard_mutation_check_regular_path_not_refused(tmp_path: Path) -> None:
    """A regular file path must NOT be refused as a device (guard discriminates)."""
    _stage_donor(tmp_path)
    res = produce_recovery_media(
        "test-target", tmp_path / "recovery.img", repo_root=tmp_path,
        specs=_test_specs(),
    )
    assert res.outcome == RecoveryMediaOutcome.PRODUCED.value


def test_output_aliasing_held_donor_refuses_without_changing_corpus(
    tmp_path: Path,
) -> None:
    donor = _stage_donor(tmp_path)
    before = donor.read_bytes()

    res = produce_recovery_media(
        "test-target", donor, repo_root=tmp_path, specs=_test_specs()
    )

    assert res.outcome == RecoveryMediaOutcome.REFUSED_UNSAFE_OUTPUT.value
    assert "output aliases held donor" in res.message
    assert donor.read_bytes() == before
    assert not donor.with_name(donor.name + rm.MANIFEST_SUFFIX).exists()


def test_existing_symlink_output_refuses_without_changing_target(
    tmp_path: Path,
) -> None:
    donor = _stage_donor(tmp_path)
    victim = tmp_path / "operator-data.img"
    victim_body = b"operator-data-must-survive"
    victim.write_bytes(victim_body)
    output_link = tmp_path / "recovery.img"
    try:
        output_link.symlink_to(victim)
    except (NotImplementedError, OSError) as exc:
        pytest.skip(f"symlinks unavailable on this test host: {exc}")

    res = produce_recovery_media(
        "test-target", output_link, repo_root=tmp_path, specs=_test_specs()
    )

    assert res.outcome == RecoveryMediaOutcome.REFUSED_UNSAFE_OUTPUT.value
    assert "existing symlink" in res.message
    assert output_link.is_symlink()
    assert victim.read_bytes() == victim_body
    assert donor.read_bytes() == _DONOR_BODY


def test_manifest_sidecar_aliasing_donor_is_refused_before_output_creation(
    tmp_path: Path,
) -> None:
    body = b"held-donor-must-not-become-a-manifest"
    rel_path = Path("held") / f"recovery.img{rm.MANIFEST_SUFFIX}"
    donor = tmp_path / rel_path
    donor.parent.mkdir(parents=True)
    donor.write_bytes(body)
    spec = RecoveryMediaSpec(
        board_target="manifest-collision-target",
        sku="manifest-collision",
        family="zynq",
        image_rel_path=donor.name,
        image_sha256=_sha256(body),
        image_size=len(body),
        contained=(),
        rank38_followable=True,
        recovery_maturity_claim="",
        repository_rel_path=rel_path.as_posix(),
    )
    output = donor.with_name("recovery.img")

    res = produce_recovery_media(
        spec.board_target,
        output,
        repo_root=tmp_path,
        specs={spec.board_target: spec},
    )

    assert res.outcome == RecoveryMediaOutcome.REFUSED_UNSAFE_OUTPUT.value
    assert "manifest aliases held donor" in res.message
    assert donor.read_bytes() == body
    assert not output.exists()


def test_manifest_sidecar_hard_linked_to_output_is_refused(tmp_path: Path) -> None:
    _stage_donor(tmp_path)
    output = tmp_path / "recovery.img"
    original = b"existing-output-must-survive"
    output.write_bytes(original)
    manifest = output.with_name(output.name + rm.MANIFEST_SUFFIX)
    try:
        os.link(output, manifest)
    except OSError as exc:
        pytest.skip(f"hard links unavailable on this test host: {exc}")

    res = produce_recovery_media(
        "test-target", output, repo_root=tmp_path, specs=_test_specs()
    )

    assert res.outcome == RecoveryMediaOutcome.REFUSED_UNSAFE_OUTPUT.value
    assert "output aliases manifest" in res.message
    assert output.read_bytes() == original
    assert manifest.read_bytes() == original


# ----------------------------------------------------------------------
# 5. Produce happy path — verbatim copy + manifest.
# ----------------------------------------------------------------------


def test_produce_emits_verbatim_image_and_manifest(tmp_path: Path) -> None:
    donor = _stage_donor(tmp_path)
    out = tmp_path / "recovery.img"
    res = produce_recovery_media(
        "test-target", out, repo_root=tmp_path, specs=_test_specs()
    )
    assert res.outcome == RecoveryMediaOutcome.PRODUCED.value
    assert res.supported
    assert res.device_contact == "none"
    assert res.block_device_write == "none"
    # verbatim: output bytes == donor bytes
    assert out.read_bytes() == donor.read_bytes()
    assert res.output_image_sha256 == _sha256(_DONOR_BODY)
    # manifest written with per-component sha256
    manifest = json.loads(Path(res.manifest_path).read_text(encoding="utf-8"))
    assert manifest["board_target"] == "test-target"
    assert manifest["image"]["sha256"] == _sha256(_DONOR_BODY)
    assert manifest["image"]["sha256_pin"] == _sha256(_DONOR_BODY)
    assert manifest["device_contact"] == "none"
    assert manifest["block_device_write"] == "none"
    assert manifest["recovery_maturity_claim"] == "evidence_only"
    assert manifest["components"][0]["name"] == "boot.bin"


def test_plan_only_verifies_donor_without_emitting(tmp_path: Path) -> None:
    _stage_donor(tmp_path)
    res = produce_recovery_media(
        "test-target", None, repo_root=tmp_path, specs=_test_specs()
    )
    assert res.outcome == RecoveryMediaOutcome.PLAN_VERIFIED.value
    assert res.supported
    assert res.source_sha256_actual == _sha256(_DONOR_BODY)
    assert "PLAN" in res.message
    assert res.output_image_path == ""


# ----------------------------------------------------------------------
# 6. Fail-closed on hash mismatch + source missing.
# ----------------------------------------------------------------------


def test_hash_mismatch_fails_closed_and_removes_output(tmp_path: Path) -> None:
    # Stage a donor whose bytes DON'T match the pinned sha256 in the spec.
    _stage_donor(tmp_path, body=b"CORRUPTED-DONOR-BYTES")
    out = tmp_path / "recovery.img"
    res = produce_recovery_media(
        "test-target", out, repo_root=tmp_path, specs=_test_specs()  # pin = clean body
    )
    assert res.outcome == RecoveryMediaOutcome.SOURCE_HASH_MISMATCH.value
    assert not out.exists()  # partial output removed


def test_source_missing_names_the_artifact(tmp_path: Path) -> None:
    # No donor staged.
    out = tmp_path / "recovery.img"
    res = produce_recovery_media(
        "test-target", out, repo_root=tmp_path, specs=_test_specs()
    )
    assert res.outcome == RecoveryMediaOutcome.SOURCE_MISSING.value
    assert VNISH_BATCH_REL_ROOT in res.source_rel_path
    assert not out.exists()


# ----------------------------------------------------------------------
# 7. Offline verify + tamper detection.
# ----------------------------------------------------------------------


def test_verify_roundtrips_produced_media(tmp_path: Path) -> None:
    _stage_donor(tmp_path)
    out = tmp_path / "recovery.img"
    produce_recovery_media("test-target", out, repo_root=tmp_path, specs=_test_specs())
    v = verify_recovery_media(out, specs=_test_specs())
    assert v.outcome == VerifyOutcome.VERIFIED.value
    assert v.verified


def test_verify_detects_tampered_image(tmp_path: Path) -> None:
    _stage_donor(tmp_path)
    out = tmp_path / "recovery.img"
    produce_recovery_media("test-target", out, repo_root=tmp_path, specs=_test_specs())
    out.write_bytes(b"TAMPERED")
    v = verify_recovery_media(out, specs=_test_specs())
    assert v.outcome == VerifyOutcome.IMAGE_HASH_MISMATCH.value
    assert not v.verified


def test_verify_missing_manifest(tmp_path: Path) -> None:
    img = tmp_path / "orphan.img"
    img.write_bytes(b"x")
    v = verify_recovery_media(img)
    assert v.outcome == VerifyOutcome.MANIFEST_MISSING.value


@pytest.mark.parametrize("declared_pin", ["repinned", "missing"])
def test_verify_cannot_repin_changed_image_in_its_own_manifest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, declared_pin: str,
) -> None:
    _stage_donor(tmp_path)
    out = tmp_path / "recovery.img"
    specs = _test_specs()
    produce_recovery_media("test-target", out, repo_root=tmp_path, specs=specs)
    sidecar = out.with_name(out.name + rm.MANIFEST_SUFFIX)
    manifest = json.loads(sidecar.read_text())
    out.write_bytes(b"CHANGED FIRST-PARTY ORDINARY BYTES")
    changed = _sha256(out.read_bytes())
    manifest["image"]["sha256"] = changed
    if declared_pin == "repinned":
        manifest["image"]["sha256_pin"] = changed
    else:
        del manifest["image"]["sha256_pin"]
    sidecar.write_text(json.dumps(manifest))
    monkeypatch.setattr(rm, "RECOVERY_MEDIA_SPECS", specs)
    checked = verify_recovery_media(out)
    assert not checked.verified and checked.outcome == VerifyOutcome.PIN_MISMATCH.value
    assert checked.pin_sha256 == _sha256(_DONOR_BODY) and checked.pin_sha256 != changed
    assert "dcent recovery media test-target --output" in checked.message


@pytest.mark.parametrize("target", ["not-registered", None])
def test_verify_requires_target_in_independent_inventory(tmp_path: Path, target) -> None:
    _stage_donor(tmp_path)
    out = tmp_path / "recovery.img"
    produce_recovery_media("test-target", out, repo_root=tmp_path, specs=_test_specs())
    sidecar = out.with_name(out.name + rm.MANIFEST_SUFFIX)
    manifest = json.loads(sidecar.read_text())
    if target is None:
        del manifest["board_target"]
    else:
        manifest["board_target"] = target
    sidecar.write_text(json.dumps(manifest))
    checked = verify_recovery_media(out)
    assert not checked.verified and checked.outcome == VerifyOutcome.MANIFEST_INVALID.value


def test_verify_uses_registered_inventory_and_preserves_optional_manifest_pin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    _stage_donor(tmp_path)
    out = tmp_path / "recovery.img"
    specs = _test_specs()
    produce_recovery_media("test-target", out, repo_root=tmp_path, specs=specs)
    sidecar = out.with_name(out.name + rm.MANIFEST_SUFFIX)
    manifest = json.loads(sidecar.read_text())
    del manifest["image"]["sha256_pin"]
    sidecar.write_text(json.dumps(manifest))
    monkeypatch.setattr(rm, "RECOVERY_MEDIA_SPECS", specs)
    checked = verify_recovery_media(out)
    assert checked.verified and checked.pin_sha256 == _sha256(_DONOR_BODY)
    assert "canonical inventory pin" in checked.message


def test_verify_custom_inventory_is_explicit_and_keeps_its_scope(tmp_path: Path) -> None:
    _stage_donor(tmp_path)
    out = tmp_path / "recovery.img"
    specs = _test_specs()
    produce_recovery_media("test-target", out, repo_root=tmp_path, specs=specs)
    assert not verify_recovery_media(out).verified  # Manifest alone cannot register a target.
    checked = verify_recovery_media(out, specs=specs)
    assert checked.verified and "provided inventory pin" in checked.message
    assert "canonical" not in checked.message


def test_verify_refuses_conflicting_declared_pin_even_for_original_bytes(tmp_path: Path) -> None:
    _stage_donor(tmp_path)
    out = tmp_path / "recovery.img"
    specs = _test_specs()
    produce_recovery_media("test-target", out, repo_root=tmp_path, specs=specs)
    sidecar = out.with_name(out.name + rm.MANIFEST_SUFFIX)
    manifest = json.loads(sidecar.read_text())
    manifest["image"]["sha256_pin"] = _sha256(b"OTHER AUTHORED FIXTURE")
    sidecar.write_text(json.dumps(manifest))
    checked = verify_recovery_media(out, specs=specs)
    assert not checked.verified and checked.outcome == VerifyOutcome.PIN_MISMATCH.value


# ----------------------------------------------------------------------
# 8. Registered maturity claims are honest (2 registered Zynq targets).
# ----------------------------------------------------------------------


def test_registered_specs_are_exactly_the_two_held_zynq_targets() -> None:
    assert set(RECOVERY_MEDIA_SPECS) == {"am2-s19j", "am2-s19pro"}
    for spec in RECOVERY_MEDIA_SPECS.values():
        assert spec.recovery_maturity_claim == "evidence_only"
        assert spec.rank38_followable is True
        assert spec.family == "zynq"


def test_extra_zynq_media_has_no_maturity_claim() -> None:
    # Held Zynq recovery media without enough evidence for a maturity flip:
    # either the board-target is unregistered, or no live boot is witnessed.
    assert set(EXTRA_ZYNQ_MEDIA_SPECS) == {
        "am1-s9",
        "am2-s17p",
        "s21-hydro-xil",
        "t21-xil",
    }
    for spec in EXTRA_ZYNQ_MEDIA_SPECS.values():
        assert spec.recovery_maturity_claim == ""


def test_am2_s17p_uses_exact_separately_held_braiins_image() -> None:
    spec = EXTRA_ZYNQ_MEDIA_SPECS["am2-s17p"]
    assert spec.repository_rel_path == BRAIINS_AM2_S17_SD_REPO_REL_PATH
    assert spec.image_sha256 == BRAIINS_AM2_S17_SD_SHA256
    assert spec.image_size == BRAIINS_AM2_S17_SD_SIZE == 112_197_632
    assert {component.name for component in spec.contained} == {
        "boot.bin",
        "u-boot.img",
        "system.bit.gz",
        "system_bm.bit.gz",
        "miner.btm",
        "miner.btm.sig",
        "fit.itb",
    }
    assert "written != booted" in spec.note
    assert "not a DCENT_OS install artifact" in spec.note


def test_repository_relative_source_is_hash_gated_without_vnish_namespace(
    tmp_path: Path,
) -> None:
    body = b"separately-held-recovery-image"
    rel_path = Path("knowledge-base") / "firmware-archive" / "held.img"
    donor = tmp_path / rel_path
    donor.parent.mkdir(parents=True)
    donor.write_bytes(body)
    spec = RecoveryMediaSpec(
        board_target="external-source-target",
        sku="external-source",
        family="zynq",
        image_rel_path=donor.name,
        image_sha256=_sha256(body),
        image_size=len(body),
        contained=(RecoveryComponent(name="boot.bin"),),
        rank38_followable=True,
        recovery_maturity_claim="",
        repository_rel_path=rel_path.as_posix(),
    )

    res = produce_recovery_media(
        spec.board_target,
        None,
        repo_root=tmp_path,
        specs={spec.board_target: spec},
    )

    assert res.outcome == RecoveryMediaOutcome.PLAN_VERIFIED.value
    assert res.source_rel_path == rel_path.as_posix()
    assert res.source_sha256_actual == _sha256(body)


# Default inventory aliases use the existing same-board planner join. These
# bodies are authored ordinary fixtures, never vendor images or devices.
def _stage_default_s17_fixture(tmp_path, monkeypatch):
    from dataclasses import replace

    spec = replace(
        rm.EXTRA_ZYNQ_MEDIA_SPECS["am2-s17p"],
        image_sha256=_sha256(_DONOR_BODY),
        image_size=len(_DONOR_BODY),
    )
    source = tmp_path / BRAIINS_AM2_S17_SD_REPO_REL_PATH
    source.parent.mkdir(parents=True)
    source.write_bytes(_DONOR_BODY)
    monkeypatch.setitem(rm.EXTRA_ZYNQ_MEDIA_SPECS, "am2-s17p", spec)
    return source, spec


@pytest.mark.parametrize("alias", ["am2-s17", "am2-s17pro", "am2-s17pro-zynq", "am2-xil-s17"])
def test_default_recovery_inventory_accepts_existing_exact_s17_aliases(tmp_path, monkeypatch, alias):
    source, spec = _stage_default_s17_fixture(tmp_path, monkeypatch)
    res = produce_recovery_media(alias, None, repo_root=tmp_path)
    assert res.outcome == RecoveryMediaOutcome.PLAN_VERIFIED.value
    assert res.board_target == "am2-s17p" and res.sku == spec.sku
    assert res.source_rel_path == BRAIINS_AM2_S17_SD_REPO_REL_PATH
    assert res.source_sha256_expected == res.source_sha256_actual == _sha256(source.read_bytes())
    assert res.recovery_maturity_claim == "" and not res.output_image_path


def test_default_alias_emits_canonical_manifest_and_keeps_reader_inventory_exact(tmp_path, monkeypatch):
    source, _ = _stage_default_s17_fixture(tmp_path, monkeypatch)
    output = tmp_path / "recovery.img"
    res = produce_recovery_media("am2-s17", output, repo_root=tmp_path)
    assert res.outcome == RecoveryMediaOutcome.PRODUCED.value
    assert output.read_bytes() == source.read_bytes()
    manifest_path = Path(res.manifest_path)
    document = json.loads(manifest_path.read_text())
    assert document["board_target"] == "am2-s17p"
    assert verify_recovery_media(output).verified
    document["board_target"] = "am2-s17"
    manifest_path.write_text(json.dumps(document))
    assert verify_recovery_media(output).outcome == VerifyOutcome.MANIFEST_INVALID.value


@pytest.mark.parametrize("target", ["am2-s17e", "am2-s17plus", "am2-t17", "am2-s17pro-future", "cv1835-s17"])
def test_default_s17_aliases_do_not_admit_other_models(tmp_path, monkeypatch, target):
    _stage_default_s17_fixture(tmp_path, monkeypatch)
    def forbidden_hash(_path):
        raise AssertionError("unrelated target reached donor hashing")
    monkeypatch.setattr(rm, "_sha256_file", forbidden_hash)
    output = tmp_path / "refused.img"
    res = produce_recovery_media(target, output, repo_root=tmp_path)
    assert not res.supported
    assert not output.exists() and not Path(str(output) + rm.MANIFEST_SUFFIX).exists()


def test_explicit_recovery_specs_keep_literal_alias_key_and_no_default_fallback(tmp_path, monkeypatch):
    from dataclasses import replace

    _, spec = _stage_default_s17_fixture(tmp_path, monkeypatch)
    custom = replace(spec, board_target="am2-s17")
    output = tmp_path / "custom.img"
    res = produce_recovery_media("am2-s17", output, repo_root=tmp_path, specs={"am2-s17": custom})
    assert res.outcome == RecoveryMediaOutcome.PRODUCED.value and res.board_target == "am2-s17"
    assert verify_recovery_media(output, specs={"am2-s17": custom}).verified
    assert not verify_recovery_media(output).verified
    empty = produce_recovery_media("am2-s17", None, repo_root=tmp_path, specs={})
    assert not empty.supported and empty.outcome == RecoveryMediaOutcome.UNKNOWN_TARGET.value


@pytest.mark.parametrize("target,profile_target,image_sha,boot_sha,slug", [
    ("am2-s19j", "am2-xil-s19jpro",
     "0d6442db1d490573492c160d331b3d64bc32f3d2d53cfc031bbe7062410b921e",
     "e473b6857b2039d40a1407934fc5b7ee82ddb04f41f376b42ccedd38f888563e", "s19jpro"),
    ("am2-s19pro", "am2-xil-s19pro",
     "a6b7c268ea1a644b5ada9b0cd5f98a793fea8c6c021742c8ccdb6dfdc4e124a3",
     "8b6d4f440bcc9bf694217c253997b4f9eecc9e57f429ba1a66d3fc768d399809", "s19pro"),
])
def test_registered_pro_recovery_specs_select_exact_model_profiles(target, profile_target, image_sha, boot_sha, slug):
    from dcent_toolbox.core.am2_xilinx_recovery import AM2_XILINX_RECOVERY_PROFILES

    spec = RECOVERY_MEDIA_SPECS[target]
    profile = AM2_XILINX_RECOVERY_PROFILES[profile_target]
    assert profile.dcent_build_target == target
    assert spec.image_sha256 == image_sha == profile.image_sha256
    assert spec.contained == (RecoveryComponent(name="boot.bin", sha256=boot_sha),)
    assert spec.image_size == 52_429_312 and spec.sku == slug + "-xil"
    assert spec.repository_rel_path == (
        f"knowledge-base/extractions/vnish-farm/{slug}/awesome-1.2.6-xil-sd-install/"
        f"awesome-{slug}-xil-sd-v1.2.6-install.img"
    )


@pytest.mark.parametrize("target", ["am2-s19j", "am2-s19pro"])
def test_registered_pro_plan_and_emit_use_exact_repository_source(tmp_path, monkeypatch, target):
    from dataclasses import replace

    body = _DONOR_BODY + target.encode()
    spec = replace(RECOVERY_MEDIA_SPECS[target], image_sha256=_sha256(body), image_size=len(body))
    source = tmp_path / spec.repository_rel_path
    source.parent.mkdir(parents=True)
    source.write_bytes(body)
    monkeypatch.setitem(rm.RECOVERY_MEDIA_SPECS, target, spec)
    planned = produce_recovery_media(target, None, repo_root=tmp_path)
    assert planned.outcome == RecoveryMediaOutcome.PLAN_VERIFIED.value
    output = tmp_path / "pro-recovery.img"
    made = produce_recovery_media(target, output, repo_root=tmp_path)
    assert made.outcome == RecoveryMediaOutcome.PRODUCED.value and made.board_target == target
    assert output.read_bytes() == body and made.source_rel_path == spec.repository_rel_path
    assert json.loads(Path(made.manifest_path).read_text())["board_target"] == target
    assert verify_recovery_media(output).verified


@pytest.mark.parametrize("target", ["am2-s19j", "am2-s19pro"])
def test_registered_pro_inventory_refuses_self_consistent_nonpro_record(tmp_path, monkeypatch, target):
    from dataclasses import replace

    pro_body, nonpro_body = _DONOR_BODY + b"-pro", _DONOR_BODY + b"-nonpro"
    current = replace(RECOVERY_MEDIA_SPECS[target], image_sha256=_sha256(pro_body), image_size=len(pro_body))
    old = replace(current, image_sha256=_sha256(nonpro_body), image_size=len(nonpro_body))
    source = tmp_path / old.repository_rel_path
    source.parent.mkdir(parents=True)
    source.write_bytes(nonpro_body)
    output = tmp_path / "old-nonpro.img"
    # Explicit caller-supplied historical inventory remains caller-owned.
    made = produce_recovery_media(target, output, repo_root=tmp_path, specs={target: old})
    assert made.outcome == RecoveryMediaOutcome.PRODUCED.value
    assert verify_recovery_media(output, specs={target: old}).verified
    monkeypatch.setitem(rm.RECOVERY_MEDIA_SPECS, target, current)
    assert verify_recovery_media(output).outcome == VerifyOutcome.PIN_MISMATCH.value
    assert produce_recovery_media(target, None, repo_root=tmp_path).outcome == RecoveryMediaOutcome.SOURCE_HASH_MISMATCH.value


@pytest.mark.parametrize("target,nonpro_profile", [("am2-s19j", "am2-xil-s19j"), ("am2-s19pro", "am2-xil-s19")])
def test_registered_pro_factory_refuses_nonpro_profile_binding(target, nonpro_profile):
    with pytest.raises(RuntimeError, match="not exact"):
        rm._spec_from_exact_xil_profile(target, nonpro_profile, "authored/nonpro.img")


_PRO_RECOVERY_ALIASES = [
    ("am2-s19jpro-zynq", "am2-s19j"),
    ("am2-s19jpro", "am2-s19j"),
    ("am2-xil-s19jpro", "am2-s19j"),
    ("am2-s19pro-zynq", "am2-s19pro"),
    ("am2-xil-s19pro", "am2-s19pro"),
]


def _stage_pro_alias_fixture(tmp_path, monkeypatch, canonical):
    from dataclasses import replace

    body = _DONOR_BODY + canonical.encode()
    spec = replace(RECOVERY_MEDIA_SPECS[canonical], image_sha256=_sha256(body), image_size=len(body))
    source = tmp_path / spec.repository_rel_path
    source.parent.mkdir(parents=True)
    source.write_bytes(body)
    monkeypatch.setitem(rm.RECOVERY_MEDIA_SPECS, canonical, spec)
    return source, spec


@pytest.mark.parametrize("alias,canonical", _PRO_RECOVERY_ALIASES)
def test_default_recovery_pro_alias_plan_uses_exact_canonical_inventory(tmp_path, monkeypatch, alias, canonical):
    source, spec = _stage_pro_alias_fixture(tmp_path, monkeypatch, canonical)
    res = produce_recovery_media(alias, None, repo_root=tmp_path)
    assert res.outcome == RecoveryMediaOutcome.PLAN_VERIFIED.value
    assert res.board_target == canonical and res.sku == spec.sku
    assert res.source_rel_path == spec.repository_rel_path
    assert res.source_sha256_expected == res.source_sha256_actual == _sha256(source.read_bytes())
    assert res.recovery_maturity_claim == spec.recovery_maturity_claim
    assert not res.output_image_path and rm.resolve_spec(alias) is None


@pytest.mark.parametrize("alias,canonical", [
    ("am2-s19jpro-zynq", "am2-s19j"), ("am2-s19pro-zynq", "am2-s19pro"),
])
def test_default_pro_alias_roundtrip_keeps_manifest_inventory_exact(tmp_path, monkeypatch, alias, canonical):
    source, _ = _stage_pro_alias_fixture(tmp_path, monkeypatch, canonical)
    output = tmp_path / "exact-pro.img"
    res = produce_recovery_media(alias, output, repo_root=tmp_path)
    assert res.outcome == RecoveryMediaOutcome.PRODUCED.value and res.board_target == canonical
    assert output.read_bytes() == source.read_bytes()
    manifest = Path(res.manifest_path)
    doc = json.loads(manifest.read_text())
    assert doc["board_target"] == canonical and verify_recovery_media(output).verified
    doc["board_target"] = alias
    manifest.write_text(json.dumps(doc))
    assert verify_recovery_media(output).outcome == VerifyOutcome.MANIFEST_INVALID.value


@pytest.mark.parametrize("target", [
    "am2-s19", "am2-xil-s19", "am2-xil-s19j", "s19pro", "am2-s19pro-hydro",
    "am2-s19jpro-plus", "am2-s19jpro-zynq-future", "amlogic-s19jpro", "cv1835-s19jpro",
])
def test_pro_recovery_aliases_do_not_collapse_other_models_or_controllers(tmp_path, monkeypatch, target):
    def forbidden_hash(_path):
        raise AssertionError("unadmitted target reached donor hashing")
    monkeypatch.setattr(rm, "_sha256_file", forbidden_hash)
    output = tmp_path / "refused.img"
    res = produce_recovery_media(target, output, repo_root=tmp_path)
    assert not res.supported
    assert not output.exists() and not Path(str(output) + rm.MANIFEST_SUFFIX).exists()


@pytest.mark.parametrize("alias,canonical", [
    ("am2-s19jpro-zynq", "am2-s19j"), ("am2-s19pro-zynq", "am2-s19pro"),
])
def test_explicit_pro_alias_inventory_keys_remain_literal(tmp_path, monkeypatch, alias, canonical):
    from dataclasses import replace

    _, selected = _stage_pro_alias_fixture(tmp_path, monkeypatch, canonical)
    custom = replace(selected, board_target=alias)
    output = tmp_path / "caller-inventory.img"
    made = produce_recovery_media(alias, output, repo_root=tmp_path, specs={alias: custom})
    assert made.outcome == RecoveryMediaOutcome.PRODUCED.value and made.board_target == alias
    assert verify_recovery_media(output, specs={alias: custom}).verified
    assert not verify_recovery_media(output).verified
    # Caller-provided canonical keys cannot be inferred for a literal alias.
    missed = produce_recovery_media(alias, None, repo_root=tmp_path, specs={canonical: selected})
    assert not missed.supported
    assert not produce_recovery_media(alias, None, repo_root=tmp_path, specs={}).supported



def test_classic_s9_held_braiins_spec_is_exact_and_artifact_only():
    spec = EXTRA_ZYNQ_MEDIA_SPECS["am1-s9"]
    assert spec.repository_rel_path == rm.BRAIINS_AM1_S9_SD_REPO_REL_PATH == (
        "research/firmware-archive/"
        "braiins-os_am1-s9_sd_2022-09-27-0-26ba61b9-22.08.1-plus.img"
    )
    assert spec.image_sha256 == rm.BRAIINS_AM1_S9_SD_SHA256 == (
        "b670463ab2976d3f09fe385f4bfd26330976c3f5bf0d5a22433c109222d7ff6f"
    )
    assert spec.image_size == rm.BRAIINS_AM1_S9_SD_SIZE == 112_197_632
    assert spec.image_rel_path == Path(spec.repository_rel_path).name
    assert spec.family == "zynq" and spec.sku == "braiins-am1-s9-sd"
    assert not spec.rank38_followable and spec.recovery_maturity_claim == ""
    components = {row.name: row.sha256 for row in spec.contained}
    assert set(components) == {"boot.bin", "u-boot.img", "system.bit.gz", "fit.itb", "uEnv.txt"}
    assert components["boot.bin"] == "950d19c6e5bfd9d8107def130b19fc9a5f64d824b26c0c493d5fdfe8503edac4"
    assert components["uEnv.txt"] == hashlib.sha256(b"").hexdigest()


def test_classic_s9_missing_repository_artifact_names_exact_pin(tmp_path):
    result = produce_recovery_media("am1-s9", None, repo_root=tmp_path)
    assert result.outcome == RecoveryMediaOutcome.SOURCE_MISSING.value and result.supported
    assert result.source_rel_path == rm.BRAIINS_AM1_S9_SD_REPO_REL_PATH
    assert result.source_sha256_expected == rm.BRAIINS_AM1_S9_SD_SHA256
    assert not result.output_image_path and result.recovery_maturity_claim == ""


def _stage_classic_s9_fixture(tmp_path, monkeypatch):
    from dataclasses import replace

    body = _DONOR_BODY + b"-authored-classic-s9"
    spec = replace(EXTRA_ZYNQ_MEDIA_SPECS["am1-s9"], image_sha256=_sha256(body), image_size=len(body))
    donor = tmp_path / spec.repository_rel_path
    donor.parent.mkdir(parents=True)
    donor.write_bytes(body)
    # A wrong donor in the legacy namespace must not override repository_rel_path.
    decoy = tmp_path / VNISH_BATCH_REL_ROOT / spec.image_rel_path
    decoy.parent.mkdir(parents=True)
    decoy.write_bytes(b"wrong-namespace-donor")
    monkeypatch.setitem(rm.EXTRA_ZYNQ_MEDIA_SPECS, "am1-s9", spec)
    return donor, body


def test_classic_s9_repository_source_reaches_plan_produce_and_default_reader(tmp_path, monkeypatch):
    donor, body = _stage_classic_s9_fixture(tmp_path, monkeypatch)
    planned = produce_recovery_media("am1-s9", None, repo_root=tmp_path)
    assert planned.outcome == RecoveryMediaOutcome.PLAN_VERIFIED.value
    output = tmp_path / "classic-recovery.img"
    made = produce_recovery_media("am1-s9", output, repo_root=tmp_path)
    assert made.outcome == RecoveryMediaOutcome.PRODUCED.value and output.read_bytes() == donor.read_bytes() == body
    doc = json.loads(Path(made.manifest_path).read_text())
    assert doc["board_target"] == "am1-s9" and doc["source"]["rel_path"] == rm.BRAIINS_AM1_S9_SD_REPO_REL_PATH
    assert not doc["rank38_followable"] and doc["recovery_maturity_claim"] == ""
    assert verify_recovery_media(output).verified


def test_classic_s9_wrong_repository_bytes_refuse_before_usable_output(tmp_path, monkeypatch):
    donor, _ = _stage_classic_s9_fixture(tmp_path, monkeypatch)
    donor.write_bytes(b"changed-selected-source")
    assert produce_recovery_media("am1-s9", None, repo_root=tmp_path).outcome == RecoveryMediaOutcome.SOURCE_HASH_MISMATCH.value
    output = tmp_path / "wrong.img"
    result = produce_recovery_media("am1-s9", output, repo_root=tmp_path)
    assert result.outcome == RecoveryMediaOutcome.SOURCE_HASH_MISMATCH.value
    assert not output.exists() and not Path(str(output) + rm.MANIFEST_SUFFIX).exists()


@pytest.mark.parametrize("target", [
    "am1-s9se", "am1-s9k", "am1-s9d", "am1-t9plus",
    "am1-s9i-future", "am1-s9j-c43",
])
def test_classic_s9_vendor_artifact_does_not_register_siblings(tmp_path, monkeypatch, target):
    def forbidden_hash(_path):
        raise AssertionError("sibling reached classic S9 donor")
    monkeypatch.setattr(rm, "_sha256_file", forbidden_hash)
    result = produce_recovery_media(target, tmp_path / "sibling.img", repo_root=tmp_path)
    assert not result.supported and not (tmp_path / "sibling.img").exists()


def test_classic_s9_empty_custom_inventory_does_not_use_default_held_spec(tmp_path, monkeypatch):
    _stage_classic_s9_fixture(tmp_path, monkeypatch)
    result = produce_recovery_media("am1-s9", None, repo_root=tmp_path, specs={})
    assert result.outcome == RecoveryMediaOutcome.REFUSED_NO_HELD_MEDIA.value and not result.supported


@pytest.mark.parametrize("alias", ["am1-s9i", "am1-s9j"])
def test_classic_s9_documented_recovery_alias_plan_is_canonical(tmp_path, monkeypatch, alias):
    _stage_classic_s9_fixture(tmp_path, monkeypatch)
    result = produce_recovery_media(alias, None, repo_root=tmp_path)
    assert result.outcome == RecoveryMediaOutcome.PLAN_VERIFIED.value
    assert result.board_target == "am1-s9" and result.sku == "braiins-am1-s9-sd"
    assert result.source_rel_path == rm.BRAIINS_AM1_S9_SD_REPO_REL_PATH
    assert not result.rank38_followable and result.recovery_maturity_claim == ""
    assert not result.output_image_path and rm.resolve_spec(alias) is None


@pytest.mark.parametrize("alias", ["am1-s9i", "am1-s9j"])
def test_classic_s9_alias_roundtrip_requires_canonical_manifest(tmp_path, monkeypatch, alias):
    donor, body = _stage_classic_s9_fixture(tmp_path, monkeypatch)
    output = tmp_path / "classic-alias.img"
    made = produce_recovery_media(alias, output, repo_root=tmp_path)
    assert made.outcome == RecoveryMediaOutcome.PRODUCED.value
    assert made.board_target == "am1-s9" and output.read_bytes() == donor.read_bytes() == body
    manifest_path = Path(made.manifest_path)
    doc = json.loads(manifest_path.read_text())
    assert doc["board_target"] == "am1-s9"
    assert "Classic Zynq S9/S9i/S9j only" in doc["note"]
    assert not doc["rank38_followable"] and doc["recovery_maturity_claim"] == ""
    assert verify_recovery_media(output).verified
    doc["board_target"] = alias
    manifest_path.write_text(json.dumps(doc))
    assert verify_recovery_media(output).outcome == VerifyOutcome.MANIFEST_INVALID.value


@pytest.mark.parametrize("alias", ["am1-s9i", "am1-s9j"])
def test_classic_s9_alias_keeps_donor_pin_failure(tmp_path, monkeypatch, alias):
    donor, _ = _stage_classic_s9_fixture(tmp_path, monkeypatch)
    donor.write_bytes(b"wrong-reviewed-classic-donor")
    output = tmp_path / "wrong-alias.img"
    result = produce_recovery_media(alias, output, repo_root=tmp_path)
    assert result.outcome == RecoveryMediaOutcome.SOURCE_HASH_MISMATCH.value
    assert not output.exists() and not Path(str(output) + rm.MANIFEST_SUFFIX).exists()


@pytest.mark.parametrize("alias", ["am1-s9i", "am1-s9j"])
def test_explicit_classic_recovery_inventory_does_not_infer_default_alias(tmp_path, monkeypatch, alias):
    _stage_classic_s9_fixture(tmp_path, monkeypatch)
    def forbidden_hash(_path):
        raise AssertionError("custom inventory acquired default recovery alias")
    monkeypatch.setattr(rm, "_sha256_file", forbidden_hash)
    for specs in ({}, {"am1-s9": EXTRA_ZYNQ_MEDIA_SPECS["am1-s9"]}):
        result = produce_recovery_media(alias, None, repo_root=tmp_path, specs=specs)
        assert not result.supported and result.board_target == alias


@pytest.mark.parametrize("alias", ["am1-s9i", "am1-s9j"])
def test_explicit_classic_recovery_inventory_keeps_literal_key(tmp_path, monkeypatch, alias):
    from dataclasses import replace

    _, body = _stage_classic_s9_fixture(tmp_path, monkeypatch)
    custom = replace(EXTRA_ZYNQ_MEDIA_SPECS["am1-s9"], board_target=alias)
    output = tmp_path / "custom-classic.img"
    result = produce_recovery_media(alias, output, repo_root=tmp_path, specs={alias: custom})
    assert result.outcome == RecoveryMediaOutcome.PRODUCED.value
    assert result.board_target == alias and output.read_bytes() == body
    assert verify_recovery_media(output, specs={alias: custom}).verified
    assert not verify_recovery_media(output).verified
