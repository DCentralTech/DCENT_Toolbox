"""Signed S21 whole-card intake/copy; synthetic geometry is not boot firmware.

The optional actual corpus is required by the finite campaign packet. Default
consumer tests remain self-contained and exercise external signature trust,
purpose/tuple/key limits, full-byte copying and anchored-file refusal.
"""
import argparse
import copy
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest

from dcent_toolbox.core import modern_amlogic_native_sd as media


def geometry():
    raw = bytearray(media.IMAGE_BYTES)
    raw[446:462] = struct.pack("<B3sB3sII", 0x80, b"\xfe\xff\xff", 0x0e, b"\xfe\xff\xff", 2048, 129024)
    raw[510:512] = b"\x55\xaa"
    boot = bytearray(512)
    for offset, value in ((11, 512), (14, 4), (17, 512), (22, 128)):
        struct.pack_into("<H", boot, offset, value)
    boot[13], boot[16] = 4, 2
    struct.pack_into("<I", boot, 28, 2048)
    struct.pack_into("<I", boot, 32, 129024)
    boot[54:62], boot[510:512] = b"FAT16   ", b"\x55\xaa"
    raw[1048576:1049088] = boot
    return bytes(raw)


def synthetic_report(raw):
    """A test-authority attestation, not a nested payload or boot claim."""
    prefix = "dcentos/s21-managed/" + media.ROOT["sha256"] + "/"
    members = {"Image": media.KERNEL, "ramdisk.uimage": media.ROOT,
               "final.dtb": media.pin(b"synthetic-metadata-dtb"), "boot-guard.bin": media.pin(b"synthetic-guard")}
    files = {prefix + n: p for n, p in members.items()}
    files.update({prefix + "boot-managed.scr": media.pin(bytes(200)), "aml_autoscript": media.pin(bytes(200)),
                  "DCENT-MANAGED.cmd": media.pin(b"synthetic-launcher"), "dcent-aml-restart2-update": media.HELPER,
                  "DCENT-S21-MANAGED.txt": media.pin(b"TEST geometry only"), "DCENT-S21-MANAGED.json": media.pin(b"{}")})
    report = {"schema": "dcentos.modern-aml-restricted-init-sd/v1", "board_target": media.TARGET,
              "status": "DEVELOPMENT_ORIGINAL_RESTRICTED_INIT_MEDIA", "resident_bl33_required": media.RESIDENT,
              "source_dtb": media.DTB, "source_package": media.PACKAGE, "linux_helper": media.HELPER,
              "bootargs": "console=ttyAML0,115200n8 rdinit=/init",
              "entry": "operator Linux RESTART2(update) -> resident default update -> aml_autoscript",
              "copy_directory": "/" + prefix.rstrip("/"), "members": members,
              "derived_root": {"derived_ramdisk": media.ROOT,
                               "runtime_development_signature_inherited_on_unchanged_roles": True,
                               "original_init_and_early_worker_unchanged": True,
                               "passwords_and_mutation_policy_unchanged": True,
                               "derivation": {"added_public_key": media.PUBLIC_KEY,
                                              "added_cpio_path": "./etc/dcentos/management-authorized-key.pub",
                                              "added_file_mode": 0o100644, "added_file_uid_gid_nlink": [0, 0, 1],
                                              "all_original_records_and_member_metadata_unchanged": True}},
              "source_userspace": {"runtime": {"board_target": media.TARGET, "version": "0.10.0",
                 "daemon_sha256": "f44abd428bef29db0fea92cff2464e0a72dc5d93170ab77ca0702099b91cc444"}},
              "card_files": files, "card": {"image": media.pin(raw), "files": files, "mtools_complete_readback": True}}
    for flag in ("original_init_selected", "external_media_marker_preserved", "early_helper_decision_preserved",
                 "trusted_verified_media_required", "resident_verify_absent_or_enabled_required"):
        report[flag] = True
    for flag in ("operator_key_ownership_proven", "init_or_SSH_executed", "early_readiness_or_storage_fabricated",
                 "normal_service_posture_forced", "daemon_started", "current_source_runtime_rebuild",
                 "new_release_signature_created", "bootloader_authenticates_guard", "hardware_tuple_observed",
                 "physical_boot_witnessed", "persistent_install_performed", "boot_selector_written_by_payload",
                 "outer_script_load_bounded", "outer_script_authenticated"):
        report[flag] = False
    return report


@pytest.fixture(scope="module")
def bundle(tmp_path_factory):
    base = tmp_path_factory.mktemp("modern-envelope")
    base.chmod(0o700)
    actual = os.environ.get("DCENT_TEST_MODERN_CARD")
    raw = (Path(actual) / media.IMAGE).read_bytes() if actual else geometry()
    report = json.loads((Path(actual) / "MANAGED_SD.json").read_text()) if actual else synthetic_report(raw)
    directory = base / "release"
    directory.mkdir(mode=0o700)
    image = directory / media.IMAGE
    image.write_bytes(raw)
    key = Ed25519PrivateKey.generate()
    value = {"schema": media.SCHEMA, "purpose": media.PURPOSE, "board_target": media.TARGET,
             "version": "TEST-envelope-consumer", "recipe": media.RECIPE, "image": {"name": media.IMAGE, **media.pin(raw)},
             "resident_bl33": media.RESIDENT, "kernel": media.KERNEL, "source_dtb": media.DTB,
             "producer_report": report, "producer_source": {"source_manifest_sha256": "a" * 64, "producer_sha256": "b" * 64},
             "qualification": media.QUALIFICATION, "entry": media.ENTRY, "key_scope": media.KEY_SCOPE}
    return base, image, value, key


@pytest.fixture
def release(bundle, monkeypatch):
    base, image, value, key = bundle
    public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    monkeypatch.setenv("DCENT_RELEASE_PUBKEY_HEX", public.hex())
    monkeypatch.delenv("DCENT_RELEASE_PUBKEY_FILE", raising=False)
    value = copy.deepcopy(value)
    def sign(document=value, signer=key):
        body = media.canonical(document)
        Path(str(image) + ".manifest.json").write_bytes(body)
        Path(str(image) + ".sig").write_bytes(signer.sign(body))
    sign()
    return base, image, value, key, sign


def test_normal_prepare_recovery_readback_without_build_tools(release, monkeypatch):
    base, image, value, _, _ = release
    monkeypatch.setattr(subprocess, "run", lambda *a, **kw: pytest.fail("consumer invoked external tool"))
    for operation in ("prepare", "recovery"):
        result = media.prepare_native_card(image, output=base / operation, operation=operation)
        assert result["state"] == "signed_modern_S21_card_prepared"
        assert result["full_output_readback"] and result["publication"]["accepted"]
        assert media.pin(Path(result["output_image"]).read_bytes()) == media.pin(image.read_bytes())
        assert result["identity"]["key_scope"] == media.KEY_SCOPE and not result["production_deployment_credential"]
        assert not result["nand_writes"] and not result["physical_boot_witnessed"]
        assert media.inspect_native_card(result["output_image"])["identity"] == result["identity"]


@pytest.mark.parametrize("field,value", [
    ("purpose", "classic-resident-recovery-native-boot"), ("board_target", "am3-s21pro"),
    ("recipe", "current-unified-release"), ("resident_bl33", {"bytes": 923584, "sha256": "0" * 64}),
    ("kernel", {"bytes": 14960648, "sha256": "0" * 64}), ("source_dtb", {}),
    ("entry", {**media.ENTRY, "physical_boot_witnessed": True}),
    ("key_scope", {**media.KEY_SCOPE, "production_deployment_credential": True}),
])
def test_valid_signature_cannot_change_purpose_tuple_or_scope(release, field, value):
    _, image, document, _, sign = release
    document[field] = value
    sign()
    with pytest.raises(ValueError):media.inspect_native_card(image)


@pytest.mark.parametrize("change", ["root", "public", "files", "readback", "runtime", "typed-runtime"])
def test_valid_signature_cannot_borrow_model_or_payload_report(release, change):
    _, image, value, _, sign = release
    report = value["producer_report"]
    if change == "root":report["derived_root"]["derived_ramdisk"] = {"bytes": 29675559, "sha256": "e362" + "0" * 60}
    elif change == "public":report["derived_root"]["derivation"]["added_public_key"] = {"bytes": 115, "sha256": "0" * 64}
    elif change == "files":report["card_files"]["burn.ini"] = media.pin(b"unwanted")
    elif change == "readback":report["card"]["mtools_complete_readback"] = False
    elif change == "runtime":report["source_userspace"]["runtime"]["version"] = "new-unified"
    else:report["source_userspace"] = []
    sign()
    with pytest.raises(ValueError):media.inspect_native_card(image)


def test_wrong_authority_and_modified_signature_refuse(release):
    _, image, _, _, sign = release
    sign(signer=Ed25519PrivateKey.generate())
    with pytest.raises(ValueError):media.inspect_native_card(image)
    sign()
    p = Path(str(image) + ".sig");raw = p.read_bytes();p.write_bytes(raw[:-1] + bytes([raw[-1] ^ 1]))
    with pytest.raises(ValueError):media.inspect_native_card(image)


@pytest.mark.parametrize("kind", ["duplicate", "noncanonical"])
def test_validly_signed_ambiguous_JSON_refuses(release, kind):
    _, image, value, key, _ = release
    body = media.canonical(value)
    if kind == "duplicate":body = b'{"schema":"foreign",'+body[1:]
    else:body = json.dumps(value, separators=(",", ":")).encode()
    Path(str(image) + ".manifest.json").write_bytes(body)
    Path(str(image) + ".sig").write_bytes(key.sign(body))
    with pytest.raises(ValueError):media.inspect_native_card(image)


def test_full_payload_change_is_rejected_and_original_restored(release):
    _, image, _, _, _ = release
    with image.open("r+b") as f:
        f.seek(-1, 2);old = f.read(1);f.seek(-1, 2);f.write(bytes([old[0] ^ 1]))
    try:
        with pytest.raises(ValueError):media.inspect_native_card(image)
    finally:
        with image.open("r+b") as f:f.seek(-1, 2);f.write(old)


def test_source_symlink_and_existing_output_refuse(release):
    base, image, _, _, _ = release
    alias = base / "alias";alias.mkdir();(alias / media.IMAGE).symlink_to(image)
    with pytest.raises((ValueError, OSError)):media.inspect_native_card(alias)
    with pytest.raises((ValueError, OSError)):media.prepare_native_card(image, output=base / "release")


def test_output_readback_failure_is_not_success(release, monkeypatch):
    base, image, _, _, _ = release
    original = media._bundle
    def fail_copy(path, resources, directory=None):
        if directory is not None:raise ValueError("injected complete output readback failure")
        return original(path, resources, directory)
    monkeypatch.setattr(media, "_bundle", fail_copy)
    with pytest.raises(media.ordinary.CopyError) as error:
        media.prepare_native_card(image, output=base / "readback-failed")
    assert error.value.outcome["accepted"] is False and error.value.outcome["partial_output_preserved"]


def test_normal_CLI_registration_and_review(release, capsys):
    from dcent_toolbox.cli.commands import sdcard
    base, image, _, _, _ = release
    parser = argparse.ArgumentParser();sub = parser.add_subparsers(dest="command");sdcard.register(sub)
    args = parser.parse_args(["sdcard", "modern-native", "prepare", "--image", str(image), "--output-format", "json"])
    assert args.func(args) == 0
    result = json.loads(capsys.readouterr().out)["result"]
    assert result["release_authentication_verified"] and result["board_target"] == "am3-s21"
    assert result["recipe"] == media.RECIPE and not result["production_deployment_credential"]


def test_actual_envelope_producer_and_explicit_authority(release, monkeypatch):
    actual = os.environ.get("DCENT_TEST_MODERN_CARD")
    proof = os.environ.get("DCENT_TEST_MODERN_ENVELOPE_PROOFS")
    if not actual or not proof:
        if os.environ.get("DCENT_REQUIRE_MODERN_ENVELOPE_CORPUS") == "1":pytest.fail("required actual modern corpus absent")
        pytest.skip("actual model-key card producer corpus not supplied")
    base, _, _, _, _ = release
    script = Path(__file__).resolve().parents[2] / "dcentos/scripts/modern_amlogic_seal_sd.py"
    spec = importlib.util.spec_from_file_location("held_modern_envelope_producer", script)
    sealer = importlib.util.module_from_spec(spec);spec.loader.exec_module(sealer)
    spec_data = json.loads(Path(proof).read_text())
    private = Ed25519PrivateKey.generate()
    private_path = base / "producer-private.pem"
    private_path.write_bytes(private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                  serialization.NoEncryption()));private_path.chmod(0o600)
    public_path = base / "producer-public.pem"
    public_path.write_bytes(private.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    monkeypatch.delenv("DCENT_RELEASE_PUBKEY_HEX", raising=False);monkeypatch.setenv("DCENT_RELEASE_PUBKEY_FILE", str(public_path))
    result = sealer.seal(Path(actual), Path(spec_data["source_manifest"]), spec_data["qualification_files"],
                         public_path, private_path, base / "actual-sealed")
    assert result["image"]["sha256"] == "1661b1d0a4c2d1808dfcb1868f5054766f71fa4b6afcd8f8dfdd4680016f83b6"
    assert media.inspect_native_card(result["output_image"])["release_authentication_verified"]
    wrong = Ed25519PrivateKey.generate().public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    wrong_path = base / "wrong-producer-public.pem";wrong_path.write_bytes(wrong)
    with pytest.raises(ValueError):
        sealer.seal(Path(actual), Path(spec_data["source_manifest"]), spec_data["qualification_files"],
                    wrong_path, private_path, base / "never-wrong-authority")
    assert not (base / "never-wrong-authority").exists()
