# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Installed, exact-target NoPIC loader review files and host transactions.

No workspace source, transport, boot command execution or device writer is used.
"""
from __future__ import annotations

import struct
import zlib

from . import nopic_aml_candidate as reader
from .capsule_rail import GeometryError, SECTOR, parse_dos_mbr
from .firmware_validator import SHA256_HEX_RE
from .flat_fat32 import read_flat_fat32

ENTRY_ADDRESS, DESCRIPTOR_ADDRESS, CHECK_ADDRESS = 0x07800000, 0x07810000, 0x07810200
NAMES = ("Image", "initrd.gz", "final.dtb", "descriptor.bin", "nopic-entry.bin")
FILES = (*NAMES, "LOAD_REVIEW.txt", "LOADER_REVIEW.json")
LIMITS = dict(zip(FILES, (32 * 1024 * 1024, 32 * 1024 * 1024, 65536, 256, 65536, 4096, 65536)))
REVIEW_FAT_BYTES = 96 * 1024**2
MAX_REVIEW_IMAGE_BYTES = 128 * 1024**2
BOOT_SOURCES = {
    "am3-s19jproa": {"bytes": 41823184, "sha256": "152edc734bcc71af5530c78f39f9e4473606ab263545d795d6809f4830c41d61"},
    "am3-s19jproplus": {"bytes": 41823293, "sha256": "8dce899c56de509e65eff96fcbb66dbbe06af0f4eccdab59d4c9c834074f3ecd"},
}
BOUNDARIES = {
    "device_contact": "none", "loader_commands_executed": False,
    "physical_entry_authorized": False, "persistent_install_authorized": False,
    "physical_readiness": False, "cold_route_observed": False, "actor_custody_observed": False,
    "release_signature_verified": False, "publication": False,
}
TRANSACTION_SCHEMA = "dcentos.nopic_aml_loader_host_transaction.v1"


class NoPicLoaderError(ValueError):
    """Malformed, changed, unsupported or mismatched exact-target local artifact."""


def require(condition, message):
    if not condition:
        raise NoPicLoaderError(message)


PROFILES = {
    "am3-s19jproa": {
        "entry": {"bytes": 24760, "sha256": "8150b77d77b40a62b46802c94205fa4161f4cc315284decc239c26f508d55a41"},
        "descriptor": {"bytes": 256, "sha256": "9abbb67e4854719ff7a1a01ab9a92c9b573658435d4c6d11fbd3fde6f726b138"},
        "data": {"bytes": 1969, "sha256": "a71b2a19b92ebfb74f50f813aecf501b76575e84baf1f3cf489fb4c8234e21f9"},
    },
    "am3-s19jproplus": {
        "entry": {"bytes": 24760, "sha256": "737468c8f50dd96981b22ad22e1a246145fba59b0579c2fb104c398ab3c04a11"},
        "descriptor": {"bytes": 256, "sha256": "759e83a99e334138725e765caa5a7f17e46af9f2d84c7351e5b21e8533a5800e"},
        "data": {"bytes": 1975, "sha256": "21eb91ec63863454605ab30f8793841eed3a97c0fa4fdd90aa347123c6c26e7f"},
    },
}

OUTER_CONTRACTS = (
    "exact target source-bound resident relocation and cold BL2/BL31 lineage with empty BL32",
    "prior secondary private-cache retirement and initialized writable EL2 architectural state",
    "no intervening secure crypto transaction and complete remaining actor/memory custody",
    "accepted Device writes and source-derived controller clock/mux profile",
    "regular-file source authentication before transport; CRC is corruption detection only",
    "real FAT/environment and data-cache clean completion before uncached first instruction fetch",
    "independent loader review, physical validation, signing and publication boundaries",
)


def inspect_bytes(files, *, expected_target):
    """Independently parse all command operands against immutable target pins."""
    target = expected_target
    require(target in PROFILES, "exact NoPIC target required")
    profile = PROFILES[target]
    require(isinstance(files, dict) and set(files) == set(FILES), "complete loader member set required")
    require(all(isinstance(raw, bytes) and 0 < len(raw) <= LIMITS[name] for name, raw in files.items()), "loader file size/type differs")
    manifest = reader.object_json(files["LOADER_REVIEW.json"])
    fields = ("schema board_target status candidate boot_source_archive compiled_runtime compiled_descriptor runtime_data "
              "members addresses command_text CRC_result_address transport CRC_is_authentication executable_runtime_artifact "
              "automatic_boot_script install_admission physical_readiness signature publication commands_executed outer_contracts").split()
    require(set(manifest) == set(fields), "loader manifest field set differs")
    require(manifest["schema"] == "dcentos.nopic_aml_loader_review.v1" and manifest["board_target"] == target
            and manifest["status"] == "local_loader_review_files", "loader identity differs")
    require(reader.pin(reader.canonical(manifest["runtime_data"])) == profile["data"], "target data provenance differs")
    require(manifest["outer_contracts"] == list(OUTER_CONTRACTS), "remaining contracts differ")
    for name in ("automatic_boot_script", "install_admission", "physical_readiness", "publication", "commands_executed", "CRC_is_authentication"):
        require(manifest[name] is False, "unrecognized authority field: " + name)
    require(manifest["signature"] is None and manifest["executable_runtime_artifact"] is True, "authentication/status differs")
    require(reader.pin(files["nopic-entry.bin"]) == profile["entry"] == manifest["compiled_runtime"], "compiled entry differs")
    descriptor = files["descriptor.bin"]
    require(reader.pin(descriptor) == profile["descriptor"] == manifest["compiled_descriptor"], "compiled descriptor differs")
    kernel, kernel_bytes, _, initrd, initrd_bytes, fdt, fdt_bytes, _ = struct.unpack_from("<8Q", descriptor, 16)
    for name, size, offset in (("Image", kernel_bytes, 80), ("initrd.gz", initrd_bytes, 112), ("final.dtb", fdt_bytes, 144)):
        require(reader.pin(files[name]) == {"bytes": size, "sha256": descriptor[offset:offset+32].hex()}, "descriptor payload differs: " + name)
    addresses = dict(zip(NAMES, (kernel, initrd, fdt, DESCRIPTOR_ADDRESS, ENTRY_ADDRESS)))
    require(manifest["members"] == {name: reader.pin(files[name]) for name in NAMES}
            and manifest["addresses"] == addresses and manifest["CRC_result_address"] == CHECK_ADDRESS, "member/placement differs")
    require(manifest["candidate"] == manifest["runtime_data"]["candidate"] ==
            {"bytes": 36782080, "sha256": descriptor[208:240].hex()}, "source candidate differs")
    require(manifest["boot_source_archive"] == BOOT_SOURCES[target] == manifest["runtime_data"]["boot_source_archive"], "boot source differs")
    require(manifest["transport"] == {"interface": "usb", "device": "0", "physical_device_identity_proven": False}, "transport differs")
    command = files["LOAD_REVIEW.txt"]
    require(manifest["command_text"] == {"name": "LOAD_REVIEW.txt", **reader.pin(command)}, "command digest differs")
    require(command.endswith(b"\n") and b"\r" not in command, "command framing differs")
    commands = command[:-1].decode("ascii").split(" && ")
    require(len(commands) == 32 and commands[0] == "icache off" and commands[-1] == "go 7800000", "command sequence differs")
    for index, name in enumerate(NAMES):
        block = [line.split(" ") for line in commands[1+index*6:7+index*6]]
        require(block[0] == ["setenv", "filesize", "0"] and block[1] == ["itest.l", "${filesize}", "==", "0"], "filesize reset differs")
        require(block[2] == ["fatload", "usb", "0", format(addresses[name], "x"), name, format(len(files[name]), "x")], "file load differs")
        require(block[3] == ["itest.l", "${filesize}", "==", format(len(files[name]), "x")], "file count differs")
        require(block[4] == ["crc32", format(addresses[name], "x"), format(len(files[name]), "x"), format(CHECK_ADDRESS, "x")], "CRC calculation differs")
        compared = int.from_bytes(zlib.crc32(files[name]).to_bytes(4, "big"), "little")
        require(block[5] == ["itest.l", "*7810200", "==", format(compared, "x")], "CRC comparison differs")
    return {"status": "local_nopic_loader_review_verified", "board_target": target, "members": manifest["members"],
            "candidate": manifest["candidate"], "boot_source_archive": manifest["boot_source_archive"],
            "command_text": manifest["command_text"], "package": package_identity(files, target),
            "files": {name: reader.pin(files[name]) for name in FILES}, **BOUNDARIES}


def package_identity(files, target):
    """Digest a versioned index of all seven exact files, including JSON bytes."""
    index = {"schema": "dcentos.nopic_aml_loader_host_identity.v1", "board_target": target,
             "files": {name: reader.pin(files[name]) for name in FILES}}
    return {"bytes": sum(len(files[name]) for name in FILES), "sha256": reader.sha(reader.canonical(index))}


def _read_package(directory, target):
    directory = reader._plain_path(directory)
    require(directory.is_dir() and {p.name for p in directory.iterdir()} == set(FILES), "complete loader directory required")
    files = {name: reader.regular_bytes(directory / name, LIMITS[name]) for name in FILES}
    report = inspect_bytes(files, expected_target=target)
    require({p.name for p in directory.iterdir()} == set(FILES), "loader directory changed")
    return files, report


def inspect_package(directory, *, expected_target):
    return _read_package(directory, expected_target)[1]


def inspect_media(image, *, expected_target, expected_package_sha256):
    """Read back the exact review namespace through the declared filesystem."""
    require(expected_target in PROFILES, "exact NoPIC target required")
    require(isinstance(expected_package_sha256, str) and SHA256_HEX_RE.fullmatch(expected_package_sha256),
            "independently recorded loader package SHA-256 required")
    raw = reader.regular_bytes(image, MAX_REVIEW_IMAGE_BYTES)
    if len(raw) == REVIEW_FAT_BYTES and raw[82:90] == b"FAT32   ":
        layout, offset = "flat_fat32", 0
    else:
        try:
            _, partitions = parse_dos_mbr(raw)
        except GeometryError as error:
            raise NoPicLoaderError(str(error)) from error
        first, *others = partitions
        require(first.type_byte in (0x0B, 0x0C) and first.status in (0, 0x80) and first.start_lba > 0
                and first.sectors * SECTOR == REVIEW_FAT_BYTES
                and not any(part.status or part.type_byte or part.start_lba or part.sectors for part in others),
                "one bounded FAT32 review partition required in MBR slot 1")
        layout, offset = "mbr_partition_1", first.start_lba * SECTOR
    end = offset + REVIEW_FAT_BYTES
    require(end <= len(raw), "declared FAT32 review partition overruns the image")
    volume = raw[offset:end]
    label = volume[71:82].decode("ascii").rstrip(" ")
    files = read_flat_fat32(volume, label=label, limits=LIMITS, partition_bytes=REVIEW_FAT_BYTES)
    report = inspect_bytes(files, expected_target=expected_target)
    require(report["package"]["sha256"] == expected_package_sha256.lower(),
            "loader package SHA-256 differs from the supplied pin")
    return {**report, "status": "local_nopic_loader_media_readback_verified",
            "media": reader.pin(raw), "layout": layout, "fat_offset_bytes": offset,
            "fat_partition_bytes": REVIEW_FAT_BYTES, "package_pin_verified": True}


def _fresh_output(output, inputs):
    output = reader._plain_path(output)
    destination = output.resolve()
    for source in inputs:
        source = reader._plain_path(source).resolve()
        require(destination != source and source not in destination.parents, "output must be outside original input directories")
    require(not output.exists(), "new output directory required")
    output.mkdir(mode=0o700)
    return output


def _checkpoint(fault, name):
    if fault:
        fault(name)


def _write_package(directory, files):
    directory.mkdir(mode=0o700)
    for name in FILES:
        reader._write_new(directory / name, files[name])
    reader._sync_directory(directory)


def _read_transaction(directory, target):
    require(target in PROFILES, "explicit exact NoPIC target required")
    directory = reader._plain_path(directory)
    require(directory.is_dir(), "host transaction directory required")
    raw = reader.regular_bytes(directory / "COMMITTED.json", 65536)
    record = reader.object_json(raw)
    require(set(record) == {"schema", "board_target", "operation", "candidate", "original", "boundaries"}
            and record["schema"] == TRANSACTION_SCHEMA and record["board_target"] == target
            and record["operation"] in ("prepare-host", "update") and record["boundaries"] == BOUNDARIES,
            "host transaction contract differs")
    names = {"candidate", "COMMITTED.json"}
    if record["operation"] == "update":
        names.add("original")
    require({p.name for p in directory.iterdir()} == names, "complete host transaction required")
    candidate, report = _read_package(directory / "candidate", target)
    require(report["package"] == record["candidate"], "committed candidate changed")
    original = None
    if record["operation"] == "update":
        original, old_report = _read_package(directory / "original", target)
        require(old_report["package"] == record["original"], "committed original changed")
    else:
        require(record["original"] is None, "prepare-host cannot claim an original")
    require(reader.regular_bytes(directory / "COMMITTED.json", 65536) == raw, "transaction changed during read")
    require({p.name for p in directory.iterdir()} == names, "transaction directory changed")
    return raw, record, candidate, original


def inspect_transaction(directory, *, expected_target):
    raw, record, _, _ = _read_transaction(directory, expected_target)
    return {"status": "local_nopic_loader_transaction_verified", "board_target": expected_target,
            "transaction": record, "commit": reader.pin(raw), **BOUNDARIES}


def prepare_host(source, output, *, expected_target, original=None, expected_original_sha256=None, fault=None):
    """Create a host transaction with an immutable copy of the original first."""
    candidate, report = _read_package(source, expected_target)
    old, old_report = None, None
    if original is None:
        require(expected_original_sha256 is None, "original digest requires an original package")
    else:
        old, old_report = _read_package(original, expected_target)
        require(old_report["package"]["sha256"] == expected_original_sha256, "original compare-and-swap identity differs")
    output = _fresh_output(output, (source,) if original is None else (source, original))
    if old is not None:
        _write_package(output / "original", old)
    _checkpoint(fault, "original_preserved")
    _write_package(output / "candidate", candidate)
    _checkpoint(fault, "candidate_written")
    require(_read_package(output / "candidate", expected_target)[0] == candidate, "staged candidate changed")
    if old is not None:
        require(_read_package(output / "original", expected_target)[0] == old, "staged original changed")
    _checkpoint(fault, "files_verified")
    record = {"schema": TRANSACTION_SCHEMA, "board_target": expected_target,
              "operation": "prepare-host" if old is None else "update", "candidate": report["package"],
              "original": None if old is None else old_report["package"], "boundaries": BOUNDARIES}
    commit = reader.canonical(record)
    reader._write_new(output / "COMMITTED.json", commit)
    _checkpoint(fault, "commit_written")
    actual_commit, actual_record, actual_candidate, actual_original = _read_transaction(output, expected_target)
    require(actual_commit == commit and actual_record == record and actual_candidate == candidate
            and actual_original == old, "committed transaction changed")
    require(_read_package(source, expected_target)[0] == candidate, "source changed during preparation")
    if old is not None:
        require(_read_package(original, expected_target)[0] == old, "original changed during preparation")
    reader._sync_directory(output)
    reader._sync_directory(output.parent)
    return {"status": "host_loader_files_prepared", "board_target": expected_target,
            "directory": str(output), "transaction": record, "commit": reader.pin(commit), **BOUNDARIES}


def recover_host(transaction_directory, output, *, expected_target, expected_original_sha256=None, fault=None):
    """Restore all original bytes into a fresh host directory; no boot commands."""
    before = _read_transaction(transaction_directory, expected_target)
    _, record, _, original = before
    require(record["operation"] == "update" and original is not None, "complete update with original required")
    if expected_original_sha256 is not None:
        require(record["original"]["sha256"] == expected_original_sha256, "recovery original compare-and-swap identity differs")
    output = _fresh_output(output, (transaction_directory,))
    for name in FILES:
        reader._write_new(output / name, original[name])
        _checkpoint(fault, "recovered_" + name)
    recovered, report = _read_package(output, expected_target)
    require(recovered == original and report["package"] == record["original"], "recovered original differs")
    _checkpoint(fault, "recovery_verified")
    require(_read_package(output, expected_target)[0] == original, "recovered package changed")
    require(_read_transaction(transaction_directory, expected_target) == before, "source transaction changed during recovery")
    reader._sync_directory(output)
    reader._sync_directory(output.parent)
    return {"status": "original_host_loader_restored", "board_target": expected_target,
            "output": str(output), "package": report["package"], **BOUNDARIES}
