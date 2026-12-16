"""Real file-backed preparation and independent S21 storage-only readback."""
from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys

import pytest

from dcent_toolbox.core import modern_amlogic_management_profile as protocol
from dcent_toolbox.core import modern_amlogic_management_sd as media


def public_key(value=1):
    wire = struct.pack(">I", 11) + b"ssh-ed25519" + struct.pack(">I", 32) + bytes([value]) * 32
    return b"ssh-ed25519 " + base64.b64encode(wire) + b" TEST-storage-fixture\n"


@pytest.fixture(scope="module")
def produced(tmp_path_factory):
    missing = [name for name in ("mkfs.fat", "mke2fs", "e2fsck", "mcopy", "mtype")
               if not shutil.which(name)]
    if missing:
        pytest.skip("ordinary-file filesystem providers unavailable: " + ", ".join(missing))
    work = tmp_path_factory.mktemp("s21-storage")
    work.chmod(0o700)
    boot_path = work / "boot.fat"
    with boot_path.open("xb") as stream:
        stream.truncate(media.BOOT_BYTES)
    subprocess.run([shutil.which("mkfs.fat"), "--invariant", "-F", "16", "-h", "2048",
                    "-i", "11223344", "-n", "S21TEST", str(boot_path)],
                   check=True, capture_output=True)
    source = work / "inventory.txt"
    source.write_bytes(b"TEST storage-only inventory; no management runtime or automatic boot\n")
    subprocess.run([shutil.which("mcopy"), "-i", str(boot_path), str(source), "::/inventory.txt"],
                   check=True, capture_output=True)
    operator = work / "operator.pub"
    operator.write_bytes(public_key())
    roles = {}
    for name in media.ROLE_NAMES:
        roles[name] = work / name
        roles[name].write_bytes(b"TEST role inventory only: " + name.encode() + b"\n")
    output = work / "prepared"
    command = [sys.executable, "-m", media.__name__, "prepare", "--boot-partition", str(boot_path),
               "--operator-key", str(operator), "--source-commit", "1" * 40, "--output", str(output)]
    for name, path in roles.items():
        command.extend(["--" + name, str(path)])
    result = subprocess.run(command, capture_output=True, timeout=120)
    assert result.returncode == 0, result.stderr.decode()
    return {"work": work, "boot_path": boot_path, "operator": operator, "roles": roles,
            "output": output, "receipt": json.loads(result.stdout), "command": command}


def inputs(produced):
    output = produced["output"]
    return (output.joinpath("management-storage.img").read_bytes(),
            output.joinpath("management-profile.json").read_bytes(),
            produced["operator"].read_bytes(),
            json.loads(output.joinpath("release-identity.json").read_bytes()))


def test_normal_module_cli_builds_exact_new_format_and_keeps_input_fat(produced):
    image, profile, operator, release = inputs(produced)
    receipt = produced["receipt"]
    original = produced["boot_path"].read_bytes()
    assert len(image) == 128 * 1024**2 and image[:512] == protocol.mbr()
    assert image[media.BOOT_OFFSET:media.DATA_OFFSET] == original
    assert receipt["boot_partition"] == media._boot_inventory(original)
    assert receipt["data_partition"]["complete_image_bytes_verified"] is True
    assert receipt["data_partition"]["label"] == "DCENT_S21_DATA"
    assert receipt["data_partition"]["regular_user_files"] == []
    assert receipt["profile_location"] == "external sidecar only"
    assert receipt["ordinary_file_readback_verified"] is True
    for name in media.ROLE_NAMES:
        assert release[name] == media.pin(produced["roles"][name].read_bytes())
    assert protocol.parse_profile(profile, operator, release)["data"]["uuid"] == (
        receipt["data_partition"]["uuid"])
    for field in ("profile_embedded_in_runtime_verified", "runtime_management_entry_verified",
                  "image_signature_verified", "runtime_or_boot_chain_admitted",
                  "physical_boot_verified", "persistent_install_performed", "mount_performed"):
        assert receipt[field] is False
    assert receipt["device_contact"] == "none" and receipt["hardware_authority"] == "none"
    assert all(row["exit_code"] == 0 for row in receipt["commands"])
    assert receipt["commands"][1]["read_only_bytes_unchanged"] is True
    assert not produced["output"].joinpath("FAILED.json").exists()
    # The complete inherited FAT file is read independently from its old offset
    # in the actual new card; no host mount or implementation reader is used.
    observed = subprocess.run([shutil.which("mtype"), "-i",
        str(produced["output"] / "management-storage.img") + "@@1048576", "::/inventory.txt"],
        check=True, capture_output=True)
    assert observed.stdout == produced["work"].joinpath("inventory.txt").read_bytes()


def test_normal_independent_inspect_cli_reads_published_files(produced):
    output = produced["output"]
    command = [sys.executable, "-m", media.__name__, "inspect", "--image",
        str(output / "management-storage.img"), "--profile", str(output / "management-profile.json"),
        "--operator-key", str(produced["operator"]), "--release-identity",
        str(output / "release-identity.json"), "--boot-sha256", produced["receipt"]["boot_partition"]["sha256"]]
    completed = subprocess.run(command, capture_output=True, timeout=120)
    assert completed.returncode == 0, completed.stderr.decode()
    document = json.loads(completed.stdout)
    assert document["storage_layout_verified"] is True
    assert document["image"] == produced["receipt"]["image"]
    assert document["boot_partition"] == produced["receipt"]["boot_partition"]
    assert document["runtime_or_boot_chain_admitted"] is False


@pytest.mark.parametrize("position", [0, 462, 510, 512, media.BOOT_OFFSET - 1,
    media.BOOT_OFFSET + 2048, media.DATA_OFFSET + 1144,
    media.DATA_OFFSET + 1024 + 104, media.DATA_OFFSET + 266 * 4096,
    media.DATA_OFFSET + 64 * 1024**2 - 1])
def test_independent_reader_detects_corruption_in_every_storage_region(produced, position):
    image, profile, operator, release = inputs(produced)
    altered = bytearray(image)
    altered[position] ^= 1
    with pytest.raises(ValueError):
        media.inspect_card(bytes(altered), profile, operator, release,
                           expected_boot_sha256=produced["receipt"]["boot_partition"]["sha256"])


@pytest.mark.parametrize("change", ["operator", "release", "profile", "boot-pin", "short", "long"])
def test_reader_joins_exact_external_input_identities(produced, change):
    image, profile, operator, release = inputs(produced)
    boot_pin = produced["receipt"]["boot_partition"]["sha256"]
    if change == "operator":
        operator = public_key(2)
    elif change == "release":
        release["daemon"]["sha256"] = "0" * 64
    elif change == "profile":
        document = json.loads(profile)
        document["data"]["uuid"] = "00000000-0000-0000-0000-000000000001"
        profile = protocol.canonical(document)
    elif change == "boot-pin":
        boot_pin = "0" * 64
    elif change == "short":
        image = image[:-1]
    else:
        image += b"\0"
    with pytest.raises(ValueError):
        media.inspect_card(image, profile, operator, release, expected_boot_sha256=boot_pin)


def test_second_real_formatter_job_is_byte_reproducible_and_preserves_first(produced):
    target = produced["work"] / "second"
    result = media.prepare(produced["boot_path"], produced["operator"], produced["roles"], "1" * 40, target)
    assert result["image"] == produced["receipt"]["image"]
    assert target.joinpath("data.ext4").read_bytes() == produced["output"].joinpath("data.ext4").read_bytes()
    with pytest.raises(FileExistsError):
        media.prepare(produced["boot_path"], produced["operator"], produced["roles"], "1" * 40, target)
    assert media.pin(target.joinpath("management-storage.img").read_bytes()) == result["image"]


def test_missing_provider_is_named_before_creating_output(produced, monkeypatch):
    monkeypatch.setattr(media.shutil, "which", lambda _name: None)
    output = produced["work"] / "missing-provider"
    with pytest.raises(ValueError, match="Linux e2fsprogs: mke2fs, e2fsck"):
        media.prepare(produced["boot_path"], produced["operator"], produced["roles"], "1" * 40, output)
    assert not output.exists()


@pytest.mark.parametrize("indirect", ["symlink", "hardlink", "directory", "fifo"])
def test_ordinary_file_intake_rejects_nonunique_or_indirect_paths_before_reading(tmp_path, indirect):
    original = tmp_path / "original"
    original.write_bytes(b"TEST regular input")
    selected = tmp_path / "selected"
    if indirect == "symlink":
        selected.symlink_to(original)
    elif indirect == "hardlink":
        os.link(original, selected)
    elif indirect == "directory":
        selected.mkdir()
    else:
        os.mkfifo(selected)
    with pytest.raises(ValueError, match="regular input"):
        media._read(selected, 1024)


def test_read_only_checker_failure_keeps_failed_job_and_emits_no_success(produced, monkeypatch):
    original = media.subprocess.run

    def fail_checker(argv, **kwargs):
        if Path(argv[0]).name == "e2fsck":
            # Do not replace the real formatter; force only the later read-only failure.
            return subprocess.CompletedProcess(argv, 4, b"TEST checker failure")
        return original(argv, **kwargs)

    monkeypatch.setattr(media.subprocess, "run", fail_checker)
    output = produced["work"] / "failed-checker"
    with pytest.raises(ValueError, match="filesystem command failed"):
        media.prepare(produced["boot_path"], produced["operator"], produced["roles"], "1" * 40, output)
    assert output.joinpath("data.ext4").stat().st_size == protocol.DATA_BYTES
    assert json.loads(output.joinpath("FAILED.json").read_bytes())["storage_layout_verified"] is False
    assert not output.joinpath("STORAGE.json").exists()
    assert not output.joinpath("management-storage.img").exists()
