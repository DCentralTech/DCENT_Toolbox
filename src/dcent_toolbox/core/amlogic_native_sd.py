# SPDX-License-Identifier: GPL-3.0-only
"""Authenticate and copy prebuilt Classic cards without build-time donor tools.

The release signature covers a purpose-bound manifest and the complete card
digest. It does not turn the resident loader's CRC into secure boot, prove a
physical boot, or select a persistent boot slot. Nested FAT contents are owned
by the independently checked release producer, not inferred by this reader.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import struct
from zipfile import BadZipFile, ZipFile
import zlib

from . import current_sd_copy as ordinary
from .install_package import verify_detached_release_signature
from .native_sd_image import _unique, direct_path, direct_path_stat, read_regular_snapshot
from .native_sd_zip import _check_directory_bound, _check_regular_member
from .sdcard_writer import _analysis_artifact_refusal

SCHEMA = "dcentos.classic-native-sd-release/v1"
PURPOSE = "classic-resident-recovery-native-boot"
TARGET = "am3-s19jpro-aml"
IMAGE = "native-sd.img"
IMAGE_BYTES = 64 * 1024**2
START = 2048
SECTORS = IMAGE_BYTES // 512 - START
MANIFEST_MAX = 128 * 1024
METADATA = ((".manifest.json", MANIFEST_MAX), (".sig", 64))
ZIP_MAX = IMAGE_BYTES + MANIFEST_MAX + 1024**2
RESIDENT = {"bytes": 923584, "sha256": "103c64d90f72fffeb1a79d0133c656a31eecff959fd1502e0c302adc66f6711e"}
KERNEL = {"bytes": 14960648, "sha256": "d5013ac9f545df3b0792ea2cd8902b51e323bbb6f73ff0fea17bbee9f6157fe6"}
DTB = {"bytes": 20945, "sha256": "540c1770543d9620e106ea4287c2a534f5efd85c912e97d6be6295930506b257"}
ENTRY = {
    "resident_recovery_entry_required": True,
    "insertion_only_boot_proven": False,
    "vendor_outer_fatload_bounded": False,
    "trusted_verified_media_required": True,
    "outer_autoscr_crc": "verify absent (-1) or enabled (1); verify=no (0) disables it",
    "console_forces_verify_yes_before_autoscr": True,
    "bootloader_authenticates_guard": False,
    "boot_selector_changed": False,
    "burn_slot_used": False,
    "physical_boot_witnessed": False,
}
LIFECYCLE = (
    "Enter the exact resident Classic recovery/update SD path; insertion-only boot is unproven. "
    "Use trusted verified media. Correct an existing verify=no before entry, or use the supplied "
    "bounded console launcher, which forces verify=yes before autoscr. Stock boot selection is preserved."
)


def canonical(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()


def _need(ok, message):
    if not ok:
        raise ValueError(message)


def _pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def _digest(value, count=64):
    return isinstance(value, str) and re.fullmatch("[0-9a-f]{" + str(count) + "}", value) is not None


def _valid_pin(value):
    return (isinstance(value, dict) and set(value) == {"bytes", "sha256"}
            and type(value["bytes"]) is int and 0 < value["bytes"] <= IMAGE_BYTES
            and _digest(value["sha256"]))


def validate_envelope(value):
    """Check the exact release purpose and joins after signature verification."""
    _need(isinstance(value, dict) and set(value) == {
        "schema", "purpose", "board_target", "version", "image", "resident_bl33", "kernel",
        "source_dtb", "native_boot", "native_sd", "release_source", "entry"},
        "Exact Classic card release manifest fields required")
    _need((value["schema"], value["purpose"], value["board_target"]) == (SCHEMA, PURPOSE, TARGET),
          "Classic card schema, purpose or exact board target differs")
    _need(value["resident_bl33"] == RESIDENT and value["kernel"] == KERNEL and value["source_dtb"] == DTB,
          "Exact Classic resident/kernel/source-DTB tuple differs")
    _need(canonical(value["entry"]) == canonical(ENTRY), "Classic resident recovery entry contract differs")
    image = value["image"]
    _need(isinstance(image, dict) and set(image) == {"name", "bytes", "sha256"}
          and image["name"] == IMAGE and type(image["bytes"]) is int
          and image["bytes"] == IMAGE_BYTES and _digest(image["sha256"]), "Exact full Classic card identity required")
    source = value["release_source"]
    _need(isinstance(source, dict) and set(source) == {
        "source_commit", "source_manifest_sha256", "role_source_commit", "qualification_sha256"}
        and _digest(source["source_commit"], 40) and _digest(source["role_source_commit"], 40)
        and _digest(source["source_manifest_sha256"]) and _digest(source["qualification_sha256"]),
        "Bound source, role and qualification identities required")
    boot, card = value["native_boot"], value["native_sd"]
    _need(isinstance(boot, dict) and isinstance(card, dict), "Native producer reports required")
    _need(boot.get("schema") == "dcentos.classic-native-boot/v1" and boot.get("board_target") == TARGET
          and boot.get("held_bl33") == RESIDENT and boot.get("source_dtb") == DTB
          and isinstance(boot.get("members"), dict) and boot["members"].get("Image") == KERNEL,
          "Native report exact loader/kernel/source-DTB identity differs")
    _need(isinstance(value["version"], str) and 0 < len(value["version"]) <= 128
          and all(ord(c) >= 32 and ord(c) != 127 for c in value["version"])
          and boot.get("version") == value["version"], "Native release version differs")
    identity = boot.get("authenticated_manifest_sha256")
    _need(_digest(identity) and _valid_pin(boot.get("package"))
          and boot.get("source_package_signature_verified") is True
          and boot.get("boot_selector_changed") is False and boot.get("physical_boot_witnessed") is False
          and boot.get("bootloader_authenticates_guard") is False,
          "Native authenticated package and boot scope differ")
    prefix = "dcentos/native-boot/" + identity + "/"
    _need(boot.get("copy_directory") == "/" + prefix.rstrip("/"), "Native content-addressed placement differs")
    _need(card.get("schema") == "dcentos.classic-native-sd/v1" and card.get("board_target") == TARGET
          and card.get("image") == {k: image[k] for k in ("bytes", "sha256")}
          and card.get("mtools_complete_readback") is True, "Complete producer card readback/identity required")
    contract = card.get("entry_contract", {})
    _need(isinstance(contract, dict) and all(canonical(contract.get(k)) == canonical(v) for k, v in ENTRY.items())
          and contract.get("authenticated_manifest_sha256") == identity
          and contract.get("native_report") == _pin(canonical(boot))
          and contract.get("root_script_max_bytes") == 65535
          and type(contract.get("root_script_bytes")) is int
          and 64 < contract["root_script_bytes"] < 65536, "Producer recovery/script contract differs")
    files = contract.get("files")
    names = {"aml_autoscript", "DCENT-CONSOLE.cmd", "DCENT-CLASSIC-README.txt"} | {
        prefix + name for name in ("Image", "ramdisk.uimage", "final.dtb", "boot-guard.bin",
                                  "boot-sd.scr", "boot-ubifs.scr", "NATIVE_BOOT.json")}
    _need(isinstance(files, dict) and set(files) in (names, names | {prefix + "NATIVE_BOOT.sig"})
          and all(_valid_pin(pin) for pin in files.values()),
          "Exact signed native card member census required")
    _need(files[prefix + "NATIVE_BOOT.json"] == _pin(canonical(boot))
          and (prefix + "NATIVE_BOOT.sig" not in files or files[prefix + "NATIVE_BOOT.sig"]["bytes"] == 64)
          and files[prefix + "Image"] == KERNEL
          and files["aml_autoscript"] == files[prefix + "boot-sd.scr"]
          and files["aml_autoscript"]["bytes"] == contract["root_script_bytes"], "Native card report member joins differ")


def _check_geometry(read_at):
    """Check bounded fixed geometry; deliberately no nested FAT traversal."""
    mbr = bytearray(512)
    mbr[446:462] = struct.pack("<B3sB3sII", 0x80, b"\xfe\xff\xff", 0x0E, b"\xfe\xff\xff", START, SECTORS)
    mbr[510:512] = b"\x55\xaa"
    _need(read_at(512, 0) == mbr, "Classic card MBR differs")
    _need(read_at(START * 512 - 512, 512) == bytes(START * 512 - 512), "Classic card raw-loader gap is not zero")
    boot = read_at(512, START * 512)
    _need(len(boot) == 512, "Short Classic card FAT boot sector")
    sectors = struct.unpack_from("<H", boot, 19)[0] or struct.unpack_from("<I", boot, 32)[0]
    reserved, roots, fat_size = (struct.unpack_from("<H", boot, offset)[0] for offset in (14, 17, 22))
    cluster = boot[13]
    _need(boot[510:512] == b"\x55\xaa" and struct.unpack_from("<H", boot, 11)[0] == 512
          and struct.unpack_from("<I", boot, 28)[0] == START and sectors == SECTORS
          and 0 < reserved < SECTORS and boot[16] == 2 and roots > 0 and fat_size > 0
          and 0 < cluster <= 128 and cluster & (cluster - 1) == 0 and boot[54:62] == b"FAT16   ",
          "Classic card FAT16 geometry differs")
    data_sectors = SECTORS - reserved - 2 * fat_size - (roots * 32 + 511) // 512
    clusters = data_sectors // cluster
    _need(4085 <= clusters < 65525 and (clusters + 2) * 2 <= fat_size * 512, "Classic FAT16 capacity differs")
    first = (START + reserved) * 512
    _need(read_at(fat_size * 512, first) == read_at(fat_size * 512, first + fat_size * 512),
          "Classic card FAT copies differ")


def _geometry(image):
    _check_geometry(lambda length, offset: os.pread(image.fd, length, offset))


def _authenticate_manifest(metadata, signature):
    _need(len(signature) == 64, "Raw 64-byte Classic release signature required")
    error = verify_detached_release_signature(manifest_bytes=metadata, signature=signature, embedded_pubkey=None)
    _need(error is None, error)
    manifest = json.loads(metadata, object_pairs_hook=_unique)
    _need(canonical(manifest) == metadata, "Canonical Classic release manifest bytes required")
    validate_envelope(manifest)
    return {"manifest_sha256": hashlib.sha256(metadata).hexdigest(), **manifest}


def _bundle(path, resources, directory=None):
    _need(ordinary._backend_available(), "Classic card copying requires the Linux anchored-file backend")
    path = ordinary._canonical(path)
    if path.is_dir():
        path /= IMAGE
    _need(path.name == IMAGE, "Use the exact native-sd.img release filename")
    if directory is None:
        directory = ordinary._Directory(path.parent)
        resources.append(directory)
    _need(directory.path == path.parent, "Classic release differs from held directory")
    files = []
    # Authenticate small bounded metadata before opening/reading the full image.
    for suffix, maximum in METADATA:
        item = ordinary._File(directory, IMAGE + suffix, maximum)
        resources.append(item)
        files.append(item)
    metadata, signature = (b"".join(item.chunks()) for item in files)
    identity = _authenticate_manifest(metadata, signature)
    image = ordinary._File(directory, IMAGE, IMAGE_BYTES)
    resources.append(image)
    _need(image.size == IMAGE_BYTES and image.sha == identity["image"]["sha256"], "Complete signed Classic card digest/size differs")
    _geometry(image)
    files.append(image)
    for item in files:
        item.check()
    return files, identity


def _portable_review(path):
    label = "Classic release"
    path, directories = direct_path(path, label=label)
    info = direct_path_stat(path, label=label)
    if stat.S_ISDIR(info.st_mode):
        directories[path] = info
        path /= IMAGE
    _need(path.name == IMAGE, "Use the exact native-sd.img release filename")

    def snapshot(item, maximum):
        direct_path_stat(item, label=label)
        return read_regular_snapshot(item, maximum, label="Classic release " + item.name)

    companions = [(path.with_name(IMAGE + suffix), maximum) for suffix, maximum in METADATA]
    metadata, signature = (snapshot(item, maximum) for item, maximum in companions)
    identity = _authenticate_manifest(metadata, signature)
    image_before = direct_path_stat(path, label=label)
    image = read_regular_snapshot(path, IMAGE_BYTES, label="Classic release " + IMAGE)
    image_pin = _pin(image)
    _need({"name": IMAGE, **image_pin} == identity["image"], "Complete signed Classic card digest/size differs")
    _check_geometry(lambda length, offset: image[offset:offset + length])
    rows = []
    for (item, maximum), raw in zip(companions, (metadata, signature)):
        _need(snapshot(item, maximum) == raw, "Classic release metadata changed during review")
        rows.append({"name": item.name, "path": str(item), **_pin(raw)})
    _need(ordinary._metadata(direct_path_stat(path, label=label)) == ordinary._metadata(image_before),
          "Classic release image changed during review")
    for directory, previous in directories.items():
        _need(os.path.samestat(previous, direct_path_stat(directory, label=label)),
              "Classic release directory changed during review")
    rows.append({"name": IMAGE, "path": str(path), **image_pin})
    return rows, identity


def _decode_classic_zip(packed):
    label = "Classic release ZIP"
    bounds = {IMAGE + suffix: maximum for suffix, maximum in METADATA}
    bounds[IMAGE] = IMAGE_BYTES
    _check_directory_bound(packed, label, expected_members=len(bounds))
    try:
        with ZipFile(io.BytesIO(packed)) as archive:
            infos = archive.infolist()
            members = {info.filename: info for info in infos}
            _need(len(infos) == len(bounds) and members.keys() == bounds.keys(),
                  "Classic release ZIP requires the exact image, manifest and signature names")
            for name, maximum in bounds.items():
                info = members[name]
                _check_regular_member(info, label)
                _need(0 < info.file_size <= maximum, f"{name} exceeds its Classic ZIP member bound")
            _need(members[IMAGE].file_size == IMAGE_BYTES, "Classic ZIP image size differs")

            def read(name):
                info = members[name]
                with archive.open(info) as member:
                    value = member.read(info.file_size + 1)
                _need(len(value) == info.file_size, f"{name} differs from its Classic ZIP member length")
                return value

            metadata = read(IMAGE + ".manifest.json")
            signature = read(IMAGE + ".sig")
            identity = _authenticate_manifest(metadata, signature)
            image = read(IMAGE)
    except (BadZipFile, EOFError, OSError, RuntimeError, zlib.error) as error:
        raise ValueError(f"Cannot read {label}: {error}") from error
    _need({"name": IMAGE, **_pin(image)} == identity["image"], "Complete signed Classic card digest/size differs")
    _check_geometry(lambda length, offset: image[offset:offset + length])
    return {IMAGE + ".manifest.json": metadata, IMAGE + ".sig": signature, IMAGE: image}, identity


def read_classic_zip(path):
    """Read and authenticate the exact Classic release from one ZIP snapshot."""
    label = "Classic release"
    path, directories = direct_path(path, label=label)
    direct_path_stat(path, label=label)
    packed = read_regular_snapshot(path, ZIP_MAX, label="Classic release ZIP")
    direct_path_stat(path, label=label)
    for directory, previous in directories.items():
        _need(os.path.samestat(previous, direct_path_stat(directory, label=label)),
              "Classic release directory changed during review")
    files, identity = _decode_classic_zip(packed)
    return files, identity, {"path": str(path), **_pin(packed)}


def _review_classic_zip(path):
    files, identity, archive = read_classic_zip(path)
    rows = [{"name": name, **_pin(value)} for name, value in files.items()]
    return rows, identity, archive


def inspect_native_card(path, target=TARGET):
    _need(target == TARGET, "Exact Classic S19j Pro target required")
    copy_available = ordinary._backend_available()
    path = Path(path)
    archive = None
    if path.suffix.lower() == ".zip" and not path.is_dir():
        rows, identity, archive = _review_classic_zip(path)
    elif copy_available:
        with ordinary._resources() as resources:
            files, identity = _bundle(path, resources)
            rows = [item.row() for item in files]
    else:
        rows, identity = _portable_review(path)
    return {"state": "signed_classic_native_card_reviewed", "board_target": TARGET,
            "image_path": rows[-1].get("path"), "image_sha256": identity["image"]["sha256"],
            "image_bytes": IMAGE_BYTES, "version": identity["version"],
            "release_authentication_verified": True, "proof_scope": "signed_whole_card_and_exact_resident_recovery_contract",
            "lifecycle": LIFECYCLE, "physical_boot_witnessed": False, "device_contact": "none",
            "network_contact": "none", "nand_writes": False, "identity": identity,
            "ordinary_copy_available": copy_available, "copy_files": rows,
            **({"source_archive": archive} if archive else {})}


def prepare_native_card(path, target=TARGET, *, output=None, operation="prepare", version=None):
    _need(operation in ("prepare", "recovery"), "Classic native card operation must be prepare or recovery")
    _need(output is None or ordinary._backend_available(),
          "Classic card copying requires Linux. Omit --output to authenticate the original release in place.")
    expected = inspect_native_card(path, target)
    _need(version is None or expected["version"] == version, "Requested Classic release version differs")
    if output is None:
        return {**expected, "operation": operation}
    outcome = {"accepted": False, "output_created": False, "release_files_synced": 0, "receipt_synced": False}
    try:
        archive = expected.get("source_archive")
        source = Path(archive["path"] if archive else expected["image_path"])
        output = ordinary._canonical(output)
        if not archive:
            _need(output != source.parent and source.parent not in output.parents, "Output must be outside original release directory")
        with ordinary._resources() as resources:
            if archive:
                refusal = _analysis_artifact_refusal(source)
                _need(refusal is None, refusal)
                source_directory = ordinary._Directory(source.parent)
                resources.append(source_directory)
                held = ordinary._File(source_directory, source.name, ZIP_MAX)
                resources.append(held)
                packed = b"".join(held.chunks())
                _need(_pin(packed) == {key: archive[key] for key in ("bytes", "sha256")},
                      "Classic release ZIP changed since review")
                zip_files, identity = _decode_classic_zip(packed)
                del packed
                _need(identity == expected["identity"], "Classic ZIP release identity changed since review")
                files = [held]
                copies = ((name, (value,)) for name, value in zip_files.items())
            else:
                files, identity = _bundle(source, resources)
                _need(identity == expected["identity"] and [item.row() for item in files] == expected["copy_files"],
                      "Classic release source changed since review")
                copies = ((item.name, item.chunks()) for item in files)
            parent = ordinary._Directory(output.parent)
            resources.append(parent)
            parent_stat = os.fstat(parent.fd)
            _need(parent_stat.st_uid == os.geteuid() and not parent_stat.st_mode & 0o022,
                  "Choose an owned output parent without group or world write permission")
            os.mkdir(output.name, 0o700, dir_fd=parent.fd)
            outcome["output_created"] = True
            directory = ordinary._Directory(output, parent=parent)
            resources.append(directory)
            for name, chunks in copies:
                ordinary._write(directory, name, chunks)
                outcome["release_files_synced"] += 1
            copied, observed = _bundle(output / IMAGE, resources, directory)
            _need(observed == identity, "Copied signed Classic card identity differs")
            for item in files:
                item.check()
            receipt = canonical({"schema": "dcentos.toolbox.classic-native-card-copy/v1", "purpose": PURPOSE,
                                 "board_target": TARGET, "operation": operation, "image": expected["identity"]["image"],
                                 "release_manifest_sha256": identity["manifest_sha256"], "full_output_readback": True,
                                 "physical_boot_witnessed": False,
                                 **({"source_archive_sha256": archive["sha256"]} if archive else {})})
            ordinary._write(directory, IMAGE + ".copy.json", (receipt,))
            outcome["receipt_synced"] = True
            receipt_file = ordinary._File(directory, IMAGE + ".copy.json", 4096)
            resources.append(receipt_file)
            _need(b"".join(receipt_file.chunks()) == receipt, "Local Classic copy receipt differs")
            os.fsync(directory.fd)
            os.fsync(parent.fd)
            for item in files + copied + [receipt_file]:
                item.check()
            _need(set(os.listdir(directory.fd)) == {item.name for item in copied} | {IMAGE + ".copy.json"},
                  "Classic output namespace changed")
        outcome["accepted"] = True
        outcome["all_source_and_output_close_attempted"] = True
        return {**expected, "state": "signed_classic_native_card_prepared", "operation": operation,
                "output_image": str(output / IMAGE), "preparation_receipt": str(output / (IMAGE + ".copy.json")),
                "full_output_readback": True, "publication": outcome}
    except BaseException as error:
        outcome.update(primary_error=repr(error), partial_output_preserved=outcome["output_created"])
        if isinstance(error, ordinary.CopyError):
            outcome["failure_details"] = error.outcome
        raise ordinary.CopyError("Classic card copy incomplete: " + str(error), outcome) from error
