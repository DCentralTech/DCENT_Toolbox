from __future__ import annotations

import hashlib
import json
from dataclasses import replace
from pathlib import Path
from zipfile import ZipFile

import pytest

from dcent_toolbox.core import am1_legacy_external_media as media
from dcent_toolbox.unlocks import sd_card_builder


def _payloads() -> dict[str, bytes]:
    boot = bytearray(b"\xaa" * 9000)
    boot[0x20:0x28] = bytes.fromhex("665599aa584e4c58")
    return {
        "BOOT.BIN": bytes(boot),
        "uEnv.txt": (
            b"bootargs=console=ttyPS0,115200 root=/dev/ram0 ro\n"
            b"fpgacmd=fatload mmc 0 0x2000000 system.bit 0x20 && "
            b"fpga load 0 0x2000000 0x20\n"
            b"uenvcmd=run fpgacmd && fatload mmc 0 0x2000000 uImage && "
            b"fatload mmc 0 0x3000000 devicetree.dtb && "
            b"fatload mmc 0 0x4000000 uramdisk.image.gz && "
            b"bootm 0x2000000 0x4000000 0x3000000\n"
        ),
        "system.bit": b"model-bound-fpga-bitstream",
        "uImage": bytes.fromhex("27051956") + b"kernel" * 100,
        "devicetree.dtb": bytes.fromhex("d00dfeed") + b"dtb" * 100,
        "uramdisk.image.gz": bytes.fromhex("27051956") + b"rootfs" * 100,
    }


def _bundle(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    root = tmp_path / "bundle"
    root.mkdir()
    payloads = _payloads()
    for name, payload in payloads.items():
        (root / name).write_bytes(payload)
    synthetic_boot_sha = hashlib.sha256(payloads["BOOT.BIN"]).hexdigest()
    monkeypatch.setattr(media, "RECOVERY_BOOT_SHA256", synthetic_boot_sha)
    monkeypatch.setattr(
        sd_card_builder,
        "S9_BOOT_CHAIN_SHA256",
        sd_card_builder.S9_BOOT_CHAIN_SHA256 | {synthetic_boot_sha},
    )
    monkeypatch.setattr(
        media,
        "DCENT_S9_LEGACY_ARTIFACT_SHA256",
        {
            name: hashlib.sha256(payloads[name]).hexdigest()
            for name in (
                "uEnv.txt",
                "system.bit",
                "uImage",
                "devicetree.dtb",
                "uramdisk.image.gz",
            )
        },
    )
    return root


def test_profiles_are_model_specific_but_pin_one_recovery_boot_chain() -> None:
    assert set(media.AM1_LEGACY_TARGETS) == {
        "am1-s9i",
        "am1-s9j",
        "am1-s9d",
        "am1-t9plus",
    }
    assert media.RECOVERY_BOOT_SHA256 == (
        "4004015bba6ff3d64c7626d3be2e24bf4486fe4bad1261be7b880ca6ef693e1c"
    )
    assert media.RECOVERY_DTB_SHA256 == (
        "0b1493755a432c01c87ed22dc92f7238e3caaead423d7a95166cd06223f46c97"
    )
    assert all(profile.evidence_archive_sha256 for profile in media.AM1_LEGACY_TARGETS.values())
    assert len({profile.evidence_source for profile in media.AM1_LEGACY_TARGETS.values()}) == 4


def test_s9d_archive_composition_and_readback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bundle = _bundle(tmp_path, monkeypatch)
    boot = (bundle / "BOOT.BIN").read_bytes()
    (bundle / "BOOT.BIN").unlink()
    donor = tmp_path / "s9d.zip"
    sibling = tmp_path / "t9plus.zip"
    for path, model in ((donor, "S9 Dual"), (sibling, "T9+")):
        with ZipFile(path, "w") as archive:
            archive.writestr("BOOT.bin", boot)
            archive.writestr("model.txt", model)
    monkeypatch.setitem(
        media.AM1_LEGACY_TARGETS,
        "am1-s9d",
        replace(
            media.AM1_LEGACY_TARGETS["am1-s9d"],
            evidence_archive_sha256=hashlib.sha256(donor.read_bytes()).hexdigest(),
        ),
    )

    output = tmp_path / "s9d.img"
    with pytest.raises(media.Am1LegacyExternalMediaError, match="recovery archive SHA256"):
        media.build_am1_legacy_external_media(
            "am1-s9d", bundle, output, recovery_archive=sibling, image_size_mb=32
        )
    assert not output.exists()
    built = media.build_am1_legacy_external_media(
        "am1-s9d", bundle, output, recovery_archive=donor, image_size_mb=32
    )
    assert built["fat_payload_sha256"]["BOOT.bin"] == media.RECOVERY_BOOT_SHA256
    assert built["source_analysis"]["recovery_archive"]["integrity_state"] == "verified"
    assert built["external_media_write_authorized"] is False
    assert built["operator_boot_authorized"] is False

    moved = output.rename(tmp_path / "delivered.img")
    kwargs = {"recovery_archive": donor, "expected_image_sha256": built["image_sha256"]}
    verified = media.verify_am1_s9d_external_media(moved, **kwargs)
    assert verified["fat_payload_sha256"] == built["fat_payload_sha256"]
    assert verified["state"] == "s9d-host-artifact-verified"
    with pytest.raises(media.Am1LegacyExternalMediaError, match="image SHA256"):
        media.verify_am1_s9d_external_media(
            moved, recovery_archive=donor, expected_image_sha256="0" * 64
        )
    with pytest.raises(media.Am1LegacyExternalMediaError, match="recovery archive SHA256"):
        media.verify_am1_s9d_external_media(
            moved, **{**kwargs, "recovery_archive": sibling}
        )

    # A freshly hashed image still needs every exact first-party file.
    raw = moved.read_bytes()
    payload = (bundle / "uImage").read_bytes()
    assert raw.count(payload) == 1
    edited = raw.replace(payload, payload[:-1] + b"x")
    moved.write_bytes(edited)
    with pytest.raises(media.Am1LegacyExternalMediaError, match="uImage SHA256"):
        media.verify_am1_s9d_external_media(
            moved, recovery_archive=donor, expected_image_sha256=hashlib.sha256(edited).hexdigest()
        )


def test_t9plus_recovery_zip_supplies_boot_without_manual_extraction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bundle = _bundle(tmp_path, monkeypatch)
    boot = bundle / "BOOT.BIN"
    donor = tmp_path / "t9plus.zip"
    with ZipFile(donor, "w") as archive:
        archive.writestr("BOOT.bin", boot.read_bytes())
        archive.writestr("bin/BOOT.bin", b"other role")
    boot.unlink()
    profile = media.AM1_LEGACY_TARGETS["am1-t9plus"]
    monkeypatch.setitem(
        media.AM1_LEGACY_TARGETS,
        profile.board_target,
        replace(profile, evidence_archive_sha256=hashlib.sha256(donor.read_bytes()).hexdigest()),
    )

    analysis = media.analyze_am1_legacy_bundle(
        profile.board_target, bundle, recovery_archive=donor
    )
    assert analysis.artifact_build_authorized
    assert analysis.recovery_archive.integrity_state == "verified"
    assert analysis.artifacts[0].path.endswith("!BOOT.bin")


def test_t9plus_stock_layout_build_and_readback_use_exact_member(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bundle = _bundle(tmp_path, monkeypatch)
    loose_boot = bundle / "BOOT.BIN"
    boot = loose_boot.read_bytes()
    loose_boot.unlink()
    archive_path = tmp_path / "t9+0-SD-20Tools.zip"
    with ZipFile(archive_path, "w") as archive:
        archive.writestr("BOOT.bin", b"ambiguous basename")
        archive.writestr("t9+/BOOT.bin", boot)
        archive.writestr("t9+/bin/BOOT.bin", b"installer role")
    archive_sha = hashlib.sha256(archive_path.read_bytes()).hexdigest()
    profile = media.AM1_LEGACY_TARGETS["am1-t9plus"]
    monkeypatch.setitem(
        media.AM1_LEGACY_TARGETS,
        profile.board_target,
        replace(profile, alternate_recovery_zips=((archive_sha, "t9+/BOOT.bin"),)),
    )
    image = tmp_path / "t9plus.img"
    built = media.build_am1_legacy_external_media(
        profile.board_target, bundle, image, recovery_archive=archive_path, image_size_mb=32
    )
    assert built["source_analysis"]["artifacts"][0]["path"].endswith("!t9+/BOOT.bin")
    assert built["source_analysis"]["recovery_archive"]["expected_sha256"] == archive_sha
    assert built["operator_boot_authorized"] is False
    assert built["external_media_write_authorized"] is False
    readback = media.verify_am1_legacy_external_media(
        profile.board_target, image, recovery_archive=archive_path, expected_image_sha256=built["image_sha256"]
    )
    assert readback["state"] == "t9plus-host-artifact-verified"
    assert readback["boot_container"]["sha256"] == media.RECOVERY_BOOT_SHA256
    assert readback["boot_container"]["path"].endswith("!t9+/BOOT.bin")
    assert readback["fat_payload_sha256"] == built["fat_payload_sha256"]
    with pytest.raises(media.Am1LegacyExternalMediaError, match="S9 Dual recovery archive SHA256"):
        media.verify_am1_s9d_external_media(
            image, recovery_archive=archive_path, expected_image_sha256=built["image_sha256"]
        )


@pytest.mark.parametrize("target", sorted(media.AM1_LEGACY_TARGETS))
def test_exact_bundle_admits_only_host_artifact_build(
    target: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bundle = _bundle(tmp_path, monkeypatch)

    result = media.analyze_am1_legacy_bundle(target, bundle)

    assert result.state == "experimental-bundle-admitted"
    assert result.artifact_build_authorized is True
    experimental_media = target in {"am1-s9i", "am1-s9j"}
    assert result.external_media_write_authorized is experimental_media
    assert result.operator_boot_authorized is experimental_media
    assert result.persistent_install_authorized is False
    assert result.cold_boot_witnessed is False
    assert result.device_contact == "none"
    assert result.network_contact == "none"
    assert "not independently pinned" in result.physical_selector_state


def test_hash_mismatch_fails_closed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bundle = _bundle(tmp_path, monkeypatch)
    (bundle / "devicetree.dtb").write_bytes(bytes.fromhex("d00dfeed") + b"changed")

    result = media.analyze_am1_legacy_bundle("am1-s9i", bundle)

    assert result.state == "bundle-refused"
    assert result.artifact_build_authorized is False
    assert any("devicetree.dtb SHA256" in item for item in result.missing_or_invalid)


def test_hardlinked_source_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bundle = _bundle(tmp_path, monkeypatch)
    (tmp_path / "uImage-alias").hardlink_to(bundle / "uImage")

    result = media.analyze_am1_legacy_bundle("am1-s9j", bundle)

    assert result.artifact_build_authorized is False
    assert any("hard-link aliases" in item for item in result.missing_or_invalid)


def test_symlinked_source_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bundle = _bundle(tmp_path, monkeypatch)
    original = bundle / "system.bit"
    outside = tmp_path / "outside.bit"
    outside.write_bytes(original.read_bytes())
    original.unlink()
    try:
        original.symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation is not permitted on this host")

    result = media.analyze_am1_legacy_bundle("am1-s9d", bundle)

    assert result.artifact_build_authorized is False
    assert any("non-symlink" in item for item in result.missing_or_invalid)


def test_build_produces_verified_regular_image_and_refusal_manifest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bundle = _bundle(tmp_path, monkeypatch)
    output = tmp_path / "am1-s9i-experimental.img"

    result = media.build_am1_legacy_external_media("am1-s9i", bundle, output, image_size_mb=32)

    assert output.is_file()
    assert output.stat().st_size == 32 * 1024 * 1024
    assert result["state"] == "experimental-host-artifact-built"
    assert set(result["boot_files"]) == {
        "BOOT.bin",
        "uEnv.txt",
        "system.bit",
        "uImage",
        "devicetree.dtb",
        "uramdisk.image.gz",
    }
    assert result["fat_readback_verified"] is True
    assert result["artifact_build_authorized"] is True
    assert result["operator_boot_authorized"] is True
    assert result["external_media_write_authorized"] is True
    assert result["persistent_install_authorized"] is False
    manifest = Path(result["manifest_path"])
    document = json.loads(manifest.read_text(encoding="utf-8"))
    assert document["image_sha256"] == hashlib.sha256(output.read_bytes()).hexdigest()
    assert document["source_analysis"]["physical_selector_state"].endswith(
        "not independently pinned"
    )


def test_existing_or_source_alias_output_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bundle = _bundle(tmp_path, monkeypatch)

    with pytest.raises(media.Am1LegacyExternalMediaError, match="overwrite existing"):
        media.build_am1_legacy_external_media(
            "am1-t9plus", bundle, bundle / "uImage", image_size_mb=32
        )


def test_existing_manifest_is_never_replaced_or_partially_published(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bundle = _bundle(tmp_path, monkeypatch)
    output = tmp_path / "am1-s9j.img"
    manifest = tmp_path / "am1-s9j.img.manifest.json"
    sentinel = b"operator-owned-manifest"
    manifest.write_bytes(sentinel)

    with pytest.raises(media.Am1LegacyExternalMediaError, match="overwrite existing"):
        media.build_am1_legacy_external_media(
            "am1-s9j", bundle, output, image_size_mb=32
        )

    assert manifest.read_bytes() == sentinel
    assert not output.exists()
