from __future__ import annotations

import hashlib
import json
from pathlib import Path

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
