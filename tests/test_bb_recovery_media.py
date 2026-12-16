"""Local recovery composition/inspection; actual filesystems, no devices."""
from __future__ import annotations

import io
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tarfile

import pytest

from dcent_toolbox.core import am3_bb_recovery_media as media
from dcent_toolbox.core.am3_bb_recovery_bundle import archive_bytes, read_bundle
from dcent_toolbox.core.am3_bb_recovery_keys import create_transport_keys


@pytest.fixture(scope="module")
def held_image():
    path = os.environ.get("DCENT_BB_RECOVERY_MEDIA_IMAGE")
    if not path or not Path(path).is_file():
        pytest.skip("explicit real BBCtrl recovery image required")
    if any(shutil.which(tool) is None for tool in media.TOOLS):
        pytest.skip("Linux recovery filesystem tools required")
    return Path(path).resolve()


@pytest.fixture(scope="module")
def held_bundle():
    path = os.environ.get("DCENT_BB_RECOVERY_BUNDLE")
    if not path or not Path(path).is_file():
        pytest.skip("explicit actual current recovery-only bundle required")
    return Path(path).resolve()


@pytest.fixture
def keys(tmp_path):
    directory = tmp_path / "keys"
    create_transport_keys(directory)
    return directory


def clone(source, destination):
    with source.open("rb") as handle:
        media._copy_partition(handle, destination, 0, source.stat().st_size)
    return destination


def ext_edit(image, directory, commands):
    ext = directory / "mutated.ext4"
    offset = media.P2_SECTOR * 512
    with image.open("rb") as handle:
        media._copy_partition(handle, ext, offset, image.stat().st_size - offset)
    for command in commands:
        subprocess.run(["debugfs", "-w", "-R", command, str(ext)], check=True,
                       capture_output=True, text=True)
    with image.open("r+b") as output, ext.open("rb") as source:
        for position in range(0, ext.stat().st_size, media.MIB):
            data = source.read(media.MIB)
            output.seek(offset + position)
            if output.read(len(data)) != data:
                output.seek(offset + position)
                output.write(data)


def test_real_image_inspection_uses_retained_bundle_and_never_adjacent_receipt(
        held_image, tmp_path, monkeypatch):
    image = clone(held_image, tmp_path / "card.img")
    Path(str(image) + ".json").write_text('{"image_sha256":"forged","native_install_authority":true}')
    commands = []
    run = media._run

    def observed(argv, directory):
        commands.append(argv)
        return run(argv, directory)

    monkeypatch.setattr(media, "_run", observed)
    result = media.inspect_recovery_media(image, signing_preparation=True)
    assert result["signature_state"] == "awaiting_release_signature"
    assert result["authentication_scope"] == "retained_recovery_bundle"
    assert result["image_sha256"] != "forged"
    assert result["filesystem_checks"] == {"fat": "passed", "ext4": "passed"}
    for field in ("automatic_installation", "native_install_authority", "persistent_install_ready",
                  "physical_boot_validated", "resident_bootloader_verified"):
        assert result[field] is False
    assert result["loader_evidence_image_sha256"]
    assert result["recovery_profile"] == "bbctrl-s19j-20210622-ram-recovery/v1"
    assert commands and all(Path(argv[0]).name in media.TOOLS for argv in commands)
    assert all("-w" not in argv and not any(item.startswith("/dev/") for item in argv)
               for argv in commands)


def test_actual_unsigned_media_requires_explicit_preparation(held_image):
    with pytest.raises(ValueError, match="release signature required"):
        media.inspect_recovery_media(held_image)


@pytest.mark.parametrize("position,value", [(446, b"\0"), (450, b"\x83"),
                                         (454, struct.pack("<I", 2048)),
                                         (470, struct.pack("<I", 1))])
def test_partition_substitution_refused_before_filesystem_tools(held_image, tmp_path, position, value):
    image = clone(held_image, tmp_path / "card.img")
    with image.open("r+b") as output:
        output.seek(position)
        output.write(value)
    with pytest.raises(ValueError, match="partition map"):
        media.inspect_recovery_media(image, signing_preparation=True)


@pytest.mark.parametrize("name,content", [("uEnv.txt", b"uenvcmd=run update\n"),
                                          ("boot.bin", b"unexpected boot frontend")])
def test_changed_boot_environment_or_added_frontend_refused(held_image, tmp_path, name, content):
    image = clone(held_image, tmp_path / "card.img")
    payload = tmp_path / "payload"
    payload.write_bytes(content)
    subprocess.run(["mcopy", "-o", "-i", str(image) + "@@512", str(payload), "::" + name],
                   capture_output=True, check=True)
    with pytest.raises(ValueError, match="FAT|boot environment"):
        media.inspect_recovery_media(image, signing_preparation=True)


@pytest.mark.parametrize("field,value", [("mode", "0100644"), ("uid", "1000"),
                                        ("links_count", "2")])
def test_private_key_custody_or_alias_refused(held_image, tmp_path, field, value):
    image = clone(held_image, tmp_path / "card.img")
    ext_edit(image, tmp_path, [f"set_inode_field /dcent-recovery-tools/ssh_host_ed25519_key {field} {value}"])
    with pytest.raises(ValueError, match="filesystem tool|ext4|hard-link"):
        media.inspect_recovery_media(image, signing_preparation=True)


def test_native_capsule_substitution_in_recovery_tools_refused(held_image, tmp_path):
    image = clone(held_image, tmp_path / "card.img")
    payload = tmp_path / "capsule"
    payload.write_bytes(b"a native capsule is not recovery-only authority")
    ext_edit(image, tmp_path, [f"write {payload} /dcent-recovery-tools/capsule.tar.gz"])
    with pytest.raises(ValueError, match="closed recovery-only"):
        media.inspect_recovery_media(image, signing_preparation=True)


def test_self_asserted_install_authority_does_not_change_inspection(held_image, tmp_path):
    image = clone(held_image, tmp_path / "card.img")
    ext = tmp_path / "original.ext4"
    with image.open("rb") as handle:
        offset = media.P2_SECTOR * 512
        media._copy_partition(handle, ext, offset, image.stat().st_size - offset)
    metadata = tmp_path / "metadata"
    subprocess.run(["debugfs", "-R", f"dump /dcent-recovery-tools/MEDIA.json {metadata}", str(ext)],
                   capture_output=True, check=True)
    document = json.loads(metadata.read_text())
    document["automatic_installation"] = True
    metadata.write_text(json.dumps(document))
    ext_edit(image, tmp_path, ["rm /dcent-recovery-tools/MEDIA.json",
                             f"write {metadata} /dcent-recovery-tools/MEDIA.json",
                             "set_inode_field /dcent-recovery-tools/MEDIA.json mode 0100644",
                             "set_inode_field /dcent-recovery-tools/MEDIA.json uid 0",
                             "set_inode_field /dcent-recovery-tools/MEDIA.json gid 0"])
    with pytest.raises(ValueError, match="metadata contradicts"):
        media.inspect_recovery_media(image, signing_preparation=True)


@pytest.mark.parametrize("alias", ["symlink", "hardlink", "special"])
def test_alias_or_special_image_refused_before_tools(tmp_path, monkeypatch, alias):
    original = tmp_path / "original"
    original.write_bytes(b"ordinary file")
    image = tmp_path / "alias"
    if alias == "symlink":
        image.symlink_to(original)
    elif alias == "hardlink":
        image.hardlink_to(original)
    else:
        image = Path("/dev/null")
    monkeypatch.setattr(media, "_tools", lambda: pytest.fail("must refuse before running tools"))
    with pytest.raises(ValueError, match="regular|direct"):
        media.inspect_recovery_media(image, signing_preparation=True)


def test_unsigned_bundle_and_native_container_refuse_before_builder(held_bundle, keys, tmp_path):
    runner = lambda *args, **kwargs: pytest.fail("invalid input reached builder")
    with pytest.raises(ValueError, match="release signature"):
        media.compose_recovery_media(held_bundle, tmp_path / "card.img",
                                     operator_key=keys / "operator.pub", host_key=keys / "ssh_host_ed25519_key",
                                     runner=runner)
    capsule = tmp_path / "native.tar.gz"
    capsule.write_bytes(archive_bytes({"manifest.json": b'{"native_install_authority":true}'}))
    with pytest.raises(ValueError, match="complete recovery-only"):
        media.compose_recovery_media(capsule, tmp_path / "card.img", signing_preparation=True,
                                     operator_key=keys / "operator.pub", host_key=keys / "ssh_host_ed25519_key",
                                     runner=runner)


def test_invalid_signature_never_becomes_signing_preparation(held_bundle, keys, tmp_path, monkeypatch):
    files, _ = read_bundle(held_bundle)
    files["manifest.sig"] = b"x" * 64
    signed = tmp_path / "bad-signature.tar.gz"
    signed.write_bytes(archive_bytes(files))
    monkeypatch.delenv("DCENT_RELEASE_PUBKEY_FILE", raising=False)
    monkeypatch.delenv("DCENT_RELEASE_PUBKEY_HEX", raising=False)
    with pytest.raises(ValueError, match="signature"):
        media.compose_recovery_media(signed, tmp_path / "card.img", signing_preparation=True,
                                     operator_key=keys / "operator.pub", host_key=keys / "ssh_host_ed25519_key",
                                     runner=lambda *a, **k: pytest.fail("bad signature reached builder"))


def test_zero_exit_builder_without_new_image_is_not_success(held_bundle, keys, tmp_path):
    root = tmp_path / "checkout"
    builder = root / media.BUILDER
    builder.parent.mkdir(parents=True)
    builder.write_text("# test-owned runner; not executed")
    calls = []

    def runner(argv, **kwargs):
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, "{}", "")

    with pytest.raises((ValueError, OSError)):
        media.compose_recovery_media(held_bundle, tmp_path / "card.img", signing_preparation=True,
                                     operator_key=keys / "operator.pub", host_key=keys / "ssh_host_ed25519_key",
                                     repo_root=root, runner=runner)
    assert len(calls) == 1
    assert "--recovery-only-bundle" in calls[0] and "--signing-preparation" in calls[0]
    assert not {"--device", "--capsule", "--execute", "--miner"} & set(calls[0])


def test_public_host_key_permissions_refuse_before_builder(held_bundle, keys, tmp_path):
    (keys / "ssh_host_ed25519_key").chmod(0o644)
    with pytest.raises(ValueError, match="mode 0600"):
        media.compose_recovery_media(held_bundle, tmp_path / "card.img", signing_preparation=True,
                                     operator_key=keys / "operator.pub", host_key=keys / "ssh_host_ed25519_key",
                                     runner=lambda *a, **k: pytest.fail("public private key reached builder"))


def test_builder_diagnostics_do_not_echo_private_key_material(held_bundle, keys, tmp_path):
    root = tmp_path / "checkout"
    builder = root / media.BUILDER
    builder.parent.mkdir(parents=True)
    builder.write_text("# test-owned runner; not executed")
    secret = (keys / "operator_ed25519").read_text()

    def runner(argv, **kwargs):
        return subprocess.CompletedProcess(argv, 2, "", secret)

    with pytest.raises(ValueError) as error:
        media.compose_recovery_media(held_bundle, tmp_path / "card.img", signing_preparation=True,
                                     operator_key=keys / "operator.pub", host_key=keys / "ssh_host_ed25519_key",
                                     repo_root=root, runner=runner)
    assert "PRIVATE KEY" not in str(error.value)
    assert secret not in str(error.value)
