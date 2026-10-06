# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Installed exact Classic AML native20 loader files and host recovery.

The admitted target/profile is independent of the separate NoPIC consumer.
No workspace source, transport or device writer is used.
"""
from __future__ import annotations

import struct
import zlib

from . import classic_aml_candidate as reader

TARGET = "am3-s19jpro-aml"
ENTRY_ADDRESS, DESCRIPTOR_ADDRESS, CHECK_ADDRESS = 0x07800000, 0x07810000, 0x07810200
NAMES = ("Image", "initrd.gz", "final.dtb", "descriptor.bin", "classic-entry.bin")
FILES = (*NAMES, "LOAD_REVIEW.txt", "LOADER_REVIEW.json")
LIMITS = dict(zip(FILES, (32 * 1024 * 1024, 32 * 1024 * 1024, 65536, 256, 65536, 4096, 65536)))
BOUNDARIES = {
    "device_contact": "none", "loader_commands_executed": False,
    "physical_entry_authorized": False, "persistent_install_authorized": False,
    "physical_readiness": False, "cold_route_observed": False, "actor_custody_observed": False,
    "release_signature_verified": False, "publication": False,
}
TRANSACTION_SCHEMA = "dcentos.classic_aml_loader_host_transaction.v1"


class ClassicLoaderError(ValueError):
    """Malformed, changed, unsupported or mismatched exact Classic artifact."""


def require(condition, message):
    if not condition:
        raise ClassicLoaderError(message)


ENTRY_PIN = {"bytes": 24760, "sha256": "a68490561d122d8df80dd90cbc37cda315a16d2a1a8a4c5dba520b6e17f2ec14"}

DESCRIPTOR_PIN = {"bytes": 256, "sha256": "44f1e63f5faf4657c9a01e65661b4ad0444a94cd94668211e052b5770d0c6188"}

DATA_MANIFEST_PIN = {"bytes": 1695, "sha256": "f19ea9019d8ed7c223cdcc745eca6689eeca5553b758a064656ffa2a4190ec40"}

OUTER_CONTRACTS = (
    "exact held resident relocation and cold BL2/BL31 lineage with empty BL32",
    "prior secondary private-cache retirement and initialized writable EL2 architectural state",
    "no intervening secure crypto transaction and complete remaining actor/memory custody",
    "accepted Device writes and source-derived controller clock/mux profile",
    "correct regular-file source authentication before transport; CRC is corruption detection only",
    "real FAT/environment and data-cache clean completion before uncached first instruction fetch",
    "required independent loader review, physical validation, signing and publication boundaries",
)

PROFILES = {TARGET: {"entry": ENTRY_PIN, "descriptor": DESCRIPTOR_PIN, "data": DATA_MANIFEST_PIN}}

def inspect_bytes(files, *, expected_target):
    """Read committed regular review files and check their descriptor/commands.

    This reader parses the command operands independently of command_text(). It
    accepts only this exact compiled profile and never promotes install authority.
    """
    require(expected_target == TARGET, "explicit exact Classic target required")
    require(isinstance(files, dict) and set(files) == set(FILES), "complete loader member set required")
    require(all(isinstance(raw, bytes) and 0 < len(raw) <= LIMITS[name] for name, raw in files.items()), "loader file size/type differs")
    manifest = reader.object_json(files["LOADER_REVIEW.json"])
    require(set(manifest) == set((
        "schema board_target status candidate compiled_runtime compiled_descriptor members addresses command_text transport "
        "CRC_result_address CRC_is_authentication executable_runtime_artifact automatic_boot_script install_admission "
        "physical_readiness signature publication commands_executed runtime_data outer_contracts").split()),
        "loader manifest field set differs")
    require(manifest["schema"] == "dcentos.classic_aml_loader_review.v1"
                    and manifest["board_target"] == TARGET
                    and manifest["status"] == "local_loader_review_files", "loader review identity differs")
    for name in ("automatic_boot_script", "install_admission", "physical_readiness", "publication", "commands_executed"):
        require(manifest[name] is False, "unrecognized authority field: " + name)
    require(manifest["signature"] is None and manifest["CRC_is_authentication"] is False
                    and manifest["executable_runtime_artifact"] is True, "loader authentication/status differs")
    require(reader.pin(reader.canonical(manifest["runtime_data"])) == DATA_MANIFEST_PIN
                    and manifest["outer_contracts"] == list(OUTER_CONTRACTS), "data provenance or remaining contracts differ")
    require(reader.pin(files["classic-entry.bin"]) == ENTRY_PIN and manifest["compiled_runtime"] == ENTRY_PIN,
                    "compiled runtime changed")
    descriptor = files["descriptor.bin"]
    require(reader.pin(descriptor) == DESCRIPTOR_PIN and manifest["compiled_descriptor"] == DESCRIPTOR_PIN,
                    "compiled descriptor changed")
    kernel, kernel_bytes, _, initrd, initrd_bytes, fdt, fdt_bytes, _ = struct.unpack_from("<8Q", descriptor, 16)
    addresses = {"Image": kernel, "initrd.gz": initrd, "final.dtb": fdt,
                 "descriptor.bin": DESCRIPTOR_ADDRESS, "classic-entry.bin": ENTRY_ADDRESS}
    for name, size, offset in (("Image", kernel_bytes, 80), ("initrd.gz", initrd_bytes, 112), ("final.dtb", fdt_bytes, 144)):
        require(reader.pin(files[name]) == {"bytes": size, "sha256": descriptor[offset:offset + 32].hex()},
                        "descriptor member differs: " + name)
    require(manifest["members"] == {name: reader.pin(files[name]) for name in NAMES}
                    and manifest["addresses"] == addresses and manifest["CRC_result_address"] == CHECK_ADDRESS,
                    "manifest member/placement differs")
    require(manifest["candidate"] == {"bytes": 37847040, "sha256": descriptor[208:240].hex()}, "source candidate differs")
    require(manifest["transport"] == {"interface": "usb", "device": "0", "physical_device_identity_proven": False},
                    "transport review scope differs")
    command = files["LOAD_REVIEW.txt"]
    require(manifest["command_text"] == {"name": "LOAD_REVIEW.txt", **reader.pin(command)}, "command digest differs")
    require(command.endswith(b"\n") and b"\r" not in command, "command text framing differs")
    commands = command[:-1].decode("ascii").split(" && ")
    require(len(commands) == 32 and commands[0] == "icache off"
                    and commands[-1] == "go 7800000", "command sequence differs")
    for index, name in enumerate(NAMES):
        block = [line.split(" ") for line in commands[1 + index * 6:7 + index * 6]]
        require(block[0] == ["setenv", "filesize", "0"] and block[1] == ["itest.l", "${filesize}", "==", "0"],
                        "filesize reset/readback missing")
        require(block[2] == ["fatload", "usb", "0", format(addresses[name], "x"), name, format(len(files[name]), "x")],
                        "file load bound differs")
        require(block[3] == ["itest.l", "${filesize}", "==", format(len(files[name]), "x")], "actual byte count check differs")
        require(block[4] == ["crc32", format(addresses[name], "x"), format(len(files[name]), "x"), format(CHECK_ADDRESS, "x")],
                        "CRC calculation differs")
        compared = int.from_bytes(zlib.crc32(files[name]).to_bytes(4, "big"), "little")
        require(block[5] == ["itest.l", "*7810200", "==", format(compared, "x")], "CRC comparison differs")
    return {"status": "local_classic_loader_review_verified", "board_target": TARGET, "members": manifest["members"],
            "candidate": manifest["candidate"], "command_text": manifest["command_text"],
            "package": package_identity(files, TARGET), "files": {name: reader.pin(files[name]) for name in FILES}, **BOUNDARIES}


def package_identity(files, target):
    """Digest a versioned index of all seven exact files, including JSON bytes."""
    index = {"schema": "dcentos.classic_aml_loader_host_identity.v1", "board_target": target,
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
    require(target in PROFILES, "explicit exact Classic target required")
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
    return {"status": "local_classic_loader_transaction_verified", "board_target": expected_target,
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
