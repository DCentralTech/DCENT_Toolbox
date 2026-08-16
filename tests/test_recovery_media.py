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
# 3. No-held-media Zynq refusal (am1-s9 / am2-s17p) — honest.
# ----------------------------------------------------------------------


@pytest.mark.parametrize("target", ["am1-s9"])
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
    v = verify_recovery_media(out)
    assert v.outcome == VerifyOutcome.VERIFIED.value
    assert v.verified


def test_verify_detects_tampered_image(tmp_path: Path) -> None:
    _stage_donor(tmp_path)
    out = tmp_path / "recovery.img"
    produce_recovery_media("test-target", out, repo_root=tmp_path, specs=_test_specs())
    out.write_bytes(b"TAMPERED")
    v = verify_recovery_media(out)
    assert v.outcome == VerifyOutcome.IMAGE_HASH_MISMATCH.value
    assert not v.verified


def test_verify_missing_manifest(tmp_path: Path) -> None:
    img = tmp_path / "orphan.img"
    img.write_bytes(b"x")
    v = verify_recovery_media(img)
    assert v.outcome == VerifyOutcome.MANIFEST_MISSING.value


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
