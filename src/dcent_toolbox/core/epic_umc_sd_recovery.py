# SPDX-License-Identifier: GPL-3.0-only
"""Inspect and copy exact ePIC UMC replacement-board recovery SD images."""

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import asdict, replace
from functools import partial
from hashlib import sha256
import os
from pathlib import Path
import struct
from typing import BinaryIO
from uuid import UUID
from zipfile import BadZipFile, ZipFile
from zlib import crc32

from . import current_sd_copy as ordinary
from .epic_powerplay_swu_package import (
    POWERPLAY_V1284_SDRECOVERY,
    PowerplaySdRecoveryProfile,
    _decode_sdrecovery_head,
    _zip_member_is_exact,
)
from .flattened_device_tree import FdtDocument, parse_fdt


_STANDARD = POWERPLAY_V1284_SDRECOVERY
PROFILES = {
    "antminer": replace(_STANDARD, zip_name="powerplay-antminer-sdrecovery-v1.28.4-68fe0042.zip"),
    "legacy-s19": replace(
        _STANDARD, rail="legacy-s19",
        zip_name="powerplay-antminer-legacy-s19-sdrecovery-v1.28.4-f3666758.zip",
        zip_size_bytes=540_053_724,
        zip_sha256="61bc2050d2553761a57478eeee54aef35b6ac1fffe7b34b3cb04de72834bca02",
        member_name="powerplay-antminer-legacy-s19-sdrecovery-v1.28.4-f3666758.img",
        member_crc32=0x0A52119F,
        member_sha256="14200c9cd112f2528a8ae543038fba8e1887138adff691d83c732db51a66fab8",
    ),
    "dual-antminer": replace(
        _STANDARD, rail="dual-antminer",
        zip_name="powerplay-dual-antminer-sdrecovery-v1.28.4-68fe0042.zip",
        zip_size_bytes=540_053_712,
        zip_sha256="006852ea484ab8505a985dd6978dfc70e07c49ce7f943bb03336b73d4210eaa6",
        member_name="powerplay-dual-antminer-sdrecovery-v1.28.4-68fe0042.img",
        member_crc32=0x7E04F03D,
        member_sha256="3d7a21f8c2913bfc418e5d3e95e954a39f6c2201ba1b84cbead20e958b5a2ad1",
    ),
}
_LABELS = {
    "antminer": "Standard Antminer",
    "legacy-s19": "Legacy S19",
    "dual-antminer": "Dual Antminer",
}
_ANTMINER_STANDARD_MODELS = {
    "S19j": ("BHB42701", "BHB42801", "BHB42803", "BHB42811", "BHB42821", "BHB42831"),
    "S19j Pro": ("BHB42601", "BHB42603", "BHB42621", "BHB42631", "BHB42632", "BHB42641", "BHB42651", "BHB42841"),
    "S19j Pro+": ("BHB42611", "BHB42612"),
    "S19j XP": ("BHB56804", "BHB56807", "BHB56814"),
    "S19k Pro": ("BHB56901", "BHB56902", "BHB56903", "BHB56906", "BHB56907"),
    "S19 XP": ("BHB56801", "BHB56802", "BHB56806"),
    "S21": ("BHB68601", "BHB68603", "BHB68606"),
    "S21+": ("A3HB40601", "A3HB70701", "A3HB70702", "A3HB70703"),
    "S21 Pro": ("A3HB70601", "A3HB70602", "A3HB70603"),
    "S21 XP": ("A3HB70501", "A3HB70502", "A3HB70503"),
    "T21": ("BHB68701", "BHB68703"),
}
_ANTMINER_MODEL_SOURCE = "https://epicblockchain.io/product/umc-os/"
_PUBLISHER_RELEASE = "https://github.com/epicblockchain/powerplay-antminer/releases/tag/v1.28.4"
_QEMU_DOCUMENTATION = "internal development notes"
_SOURCE_SD_DOCUMENTATION = "internal development notes"
_SOURCE_MANAGEMENT_DOCUMENTATION = "internal development notes"
_SOURCE_AUTOBOOT_DOCUMENTATION = "internal development notes"
_SOURCE_MANAGEMENT_COMMAND = (
    "python projects/dcentos/scripts/build_epic_umc_source_sd.py --rail {rail} "
    "--inputs <stage-dir> --management-witness-directory <signed-model-dir> "
    "--management-witness-public-key <public-key> --output <new-output-dir>"
)
_SOURCE_AUTOBOOT_COMMAND = (
    "dcent sdcard epic-umc-source-management {action}-autoboot --rail {rail} "
    "--directory <autoboot-bundle> --receipt-sha256 <independent-receipt-digest>"
)

_SECTOR_BYTES = 512
_GPT_HEADER = struct.Struct("<8sIIIIQQQQ16sQIII")
_GPT_ENTRY_BYTES = 128 * 128
_GPT_ENTRY_SECTORS = _GPT_ENTRY_BYTES // _SECTOR_BYTES
_STM32_HEADER_BYTES = 256
_BL2_TREE_OFFSET = 125952
_BL2_TREE_BYTES = 15870
_BL2_TREE_SHA256 = "cea7e859127adfa6290196645a1fdaa4d6578606e68d636e91f7b05d0bfb2f91"
_FIP_ENTRY = struct.Struct("<16sQQQ")
_FIP_ROLES = {
    UUID("05d0e189-53dc-1347-8d2b-500a4b7a3e38").bytes: "bl32_header",
    UUID("0b70c29b-2a5a-7840-9f65-0a5682738288").bytes: "bl32_pager",
    UUID("d6d0eea7-fcea-d54b-9782-9934f234b6e4").bytes: "bl33",
    UUID("5807e16a-8459-47be-8ed5-648e8dddab0e").bytes: "fw_config",
    UUID("08b8f1d9-c9cf-9349-a962-6fbc6b7265cc").bytes: "hw_config",
}


def _profile(rail: str) -> PowerplaySdRecoveryProfile:
    profile = PROFILES.get(rail)
    ordinary._need(profile is not None, "Select an exact ePIC UMC recovery variant")
    return profile


def source_autoboot_model(rail: str, model: str, hashboard: str) -> dict:
    """Bind an operator-supplied pair to the published single-miner roster."""
    normalized = " ".join(model.split()).casefold().removeprefix("antminer ")
    board = hashboard.strip().upper()
    for name, boards in _ANTMINER_STANDARD_MODELS.items():
        if name.casefold() != normalized:
            continue
        ordinary._need(board in boards, f"{board} is outside the published Antminer {name} hashboard roster")
        ordinary._need(rail == "antminer", f"Use the Standard rail for a single Antminer {name}")
        return {"model": f"Antminer {name}", "observed_hashboard_id": board,
                "observation_source": "operator input", "roster_source": _ANTMINER_MODEL_SOURCE,
                "controller_family": "epic-umc-stm32mp153"}
    raise ValueError(f"Select an exact model in the published ePIC Antminer single-miner roster: {model}")


def _read_at(stream: BinaryIO, offset: int, count: int) -> bytes:
    stream.seek(offset)
    value = stream.read(count)
    ordinary._need(len(value) == count, "Truncated exact ePIC recovery image")
    return value


def _gpt_header(raw: bytes, current_lba: int, other_lba: int, entries_lba: int) -> tuple:
    (
        magic, revision, size, header_crc, reserved, current, backup, first, last, guid,
        entries, entry_count, entry_size, entries_crc,
    ) = _GPT_HEADER.unpack_from(raw)
    ordinary._need(
        (magic, revision, size, reserved, current, backup, entries, entry_count, entry_size)
        == (b"EFI PART", 0x10000, _GPT_HEADER.size, 0, current_lba, other_lba, entries_lba, 128, 128),
        "Recovery GPT header geometry differs",
    )
    ordinary._need(crc32(raw[:16] + bytes(4) + raw[20:size]) == header_crc, "Recovery GPT header CRC differs")
    return first, last, guid, entries_crc


def _fip_roles(package: bytes) -> tuple[dict, FdtDocument]:
    table_end = 16 + (len(_FIP_ROLES) + 1) * _FIP_ENTRY.size
    ordinary._need(len(package) >= table_end and package.startswith(b"\x01\x00d\xaa"),
                   "Expected a complete ePIC TF-A FIP table")
    position = table_end
    roles = {}
    payloads = {}
    for entry in range(len(_FIP_ROLES)):
        identifier, offset, size, flags = _FIP_ENTRY.unpack_from(package, 16 + entry * _FIP_ENTRY.size)
        role = _FIP_ROLES.get(identifier)
        ordinary._need(role is not None and role not in roles and flags == 0
                       and position <= offset < offset + size <= len(package),
                       "Invalid or overlapping ePIC FIP role")
        payload = package[offset:offset + size]
        roles[role] = {"offset": offset, "bytes": size, "sha256": sha256(payload).hexdigest()}
        payloads[role] = payload
        position = offset + size
    terminator = _FIP_ENTRY.unpack_from(package, table_end - _FIP_ENTRY.size)
    ordinary._need(terminator == (bytes(16), position, 0, 0), "Invalid ePIC FIP terminator")
    parse_fdt(payloads["fw_config"])
    return roles, parse_fdt(payloads["hw_config"])


def describe_early_boot(fsbl: bytes, backup_fsbl: bytes, fip: bytes) -> dict:
    """Describe the format and hardware data of already pinned release roles."""
    ordinary._need(fsbl == backup_fsbl and len(fsbl) >= _STM32_HEADER_BYTES
                   and fsbl[:4] == b"STM2" and fsbl[72:76] == b"\0\0\1\0",
                   "Expected matching STM32 v1 first-stage copies")
    checksum = struct.unpack_from("<I", fsbl, 68)[0]
    size = struct.unpack_from("<I", fsbl, 76)[0]
    image_end = _STM32_HEADER_BYTES + size
    tree_end = _BL2_TREE_OFFSET + _BL2_TREE_BYTES
    ordinary._need(tree_end <= image_end <= len(fsbl) and sum(fsbl[_STM32_HEADER_BYTES:image_end]) == checksum,
                   "Invalid ePIC STM32 first-stage size or checksum")
    tree_bytes = fsbl[_BL2_TREE_OFFSET:tree_end]
    ordinary._need(sha256(tree_bytes).hexdigest() == _BL2_TREE_SHA256,
                   "First-stage hardware tree differs from the pinned ePIC v1.28.4 contract")
    tree = parse_fdt(tree_bytes)
    roles, hardware = _fip_roles(fip)
    compatibles = tree.string_list("/", "compatible")
    memory = tree.u32_cells("/memory@c0000000", "reg")
    ddr_node = "/soc/ddr@5a003000"
    ddr_bytes, = tree.u32_cells(ddr_node, "st,mem-size")
    ddr_khz, = tree.u32_cells(ddr_node, "st,mem-speed")
    ordinary._need(compatibles == hardware.string_list("/", "compatible")
                   and memory == hardware.u32_cells("/memory@c0000000", "reg")
                   and len(memory) == 2 and memory[1] == ddr_bytes,
                   "First-stage DDR and FIP hardware configuration disagree")
    storage = {}
    for role, controller in (("sd", "mmc@58005000"), ("emmc", "mmc@58007000")):
        node = tree.require_node(f"/soc/{controller}")
        width, = tree.u32_cells(node.path, "bus-width")
        storage[role] = {"node": node.path, "bus_width": width, "non_removable": node.property("non-removable") is not None}
    return {
        "compatible": compatibles,
        "first_stage_payload_bytes": size,
        "first_stage_tree_sha256": _BL2_TREE_SHA256,
        "memory_bytes": ddr_bytes,
        "ddr_frequency_khz": ddr_khz,
        "ddr_description": tree.ascii_string(ddr_node, "st,mem-name"),
        "storage": storage,
        "fip_roles": roles,
        "resident_boot_trust_verified": False,
    }


def _inspect_image(stream: BinaryIO, profile: PowerplaySdRecoveryProfile, *, boot_contract: bool = False) -> dict:
    total_sectors, remainder = divmod(profile.member_size_bytes, _SECTOR_BYTES)
    ordinary._need(remainder == 0, "Recovery image size must be a whole sector count")
    last_lba = total_sectors - 1
    backup_entries_lba = last_lba - _GPT_ENTRY_SECTORS
    head = _read_at(stream, 0, 2 * _SECTOR_BYTES + _GPT_ENTRY_BYTES)
    mbr = head[:_SECTOR_BYTES]
    ordinary._need(
        mbr[510:512] == b"\x55\xaa" and mbr[450] == 0xEE
        and struct.unpack_from("<II", mbr, 454) == (1, last_lba) and not any(mbr[462:510]),
        "Exact protective MBR required for ePIC recovery",
    )
    primary = _gpt_header(head[_SECTOR_BYTES:2 * _SECTOR_BYTES], 1, last_lba, 2)
    first, last, guid, partition_crc = primary
    primary_entries = head[2 * _SECTOR_BYTES:]
    ordinary._need(
        (first, last) == (2 + _GPT_ENTRY_SECTORS, backup_entries_lba - 1)
        and crc32(primary_entries) == partition_crc,
        "Primary recovery GPT entries differ",
    )
    layout = _decode_sdrecovery_head(head)
    ordinary._need(not any(primary_entries[len(layout.partitions) * 128:]),
                   "Unexpected recovery GPT entries after the known inventory")
    next_lba = first
    for partition in layout.partitions:
        ordinary._need(partition.first_lba == next_lba and partition.first_lba <= partition.last_lba <= last,
                       "Recovery GPT partitions must fit in sequential usable spans")
        next_lba = partition.last_lba + 1
    ordinary._need(layout.bootable_partition == "rootfs", "Recovery GPT must select the primary root filesystem")

    boot = {}
    boot_inputs = {}
    for partition, magic in zip(layout.partitions[:3], (b"STM2", b"STM2", b"\x01\x00d\xaa")):
        body = _read_at(stream, partition.first_lba * _SECTOR_BYTES, partition.size_bytes)
        ordinary._need(body.startswith(magic), f"Unexpected ePIC {partition.name} boot role")
        boot[partition.name] = {"bytes": len(body), "sha256": sha256(body).hexdigest()}
        if boot_contract:
            boot_inputs[partition.name] = body
    roots = {
        partition.name: _read_at(stream, partition.first_lba * _SECTOR_BYTES + 1080, 2) == b"\x53\xef"
        for partition in layout.partitions[3:]
    }
    ordinary._need(roots["rootfs"], "Bootable ePIC root must carry ext filesystem metadata")
    backup_region = _read_at(stream, backup_entries_lba * _SECTOR_BYTES, _GPT_ENTRY_BYTES + _SECTOR_BYTES)
    backup = _gpt_header(backup_region[_GPT_ENTRY_BYTES:], last_lba, 1, backup_entries_lba)
    ordinary._need(primary == backup and backup_region[:_GPT_ENTRY_BYTES] == primary_entries,
                   "Primary and backup recovery GPT entries differ")
    result = {
        "gpt_crc_and_backup_verified": True,
        "disk_guid": str(UUID(bytes_le=guid)),
        "bootable_partition": layout.bootable_partition,
        "partitions": [asdict(partition) for partition in layout.partitions],
        "boot_partition_digests": boot,
        "root_ext_superblock": roots,
    }
    if boot_contract:
        result["early_boot"] = describe_early_boot(boot_inputs["fsbl1"], boot_inputs["fsbl2"], boot_inputs["fip"])
    return result


def _owned_file(path, maximum, resources):
    path = ordinary._canonical(Path(path).expanduser())
    parent = ordinary._Directory(path.parent)
    resources.append(parent)
    item = ordinary._File(parent, path.name, maximum)
    resources.append(item)
    return item


@contextmanager
def _archive_member(held, profile: PowerplaySdRecoveryProfile):
    ordinary._need((held.size, held.sha) == (profile.zip_size_bytes, profile.zip_sha256),
                   "Archive differs from the selected exact ePIC UMC recovery release")
    with open(f"/proc/self/fd/{held.fd}", "rb") as opened, ZipFile(opened) as archive:
        members = archive.infolist()
        ordinary._need(
            not archive.comment and len(members) == 1 and _zip_member_is_exact(
                members[0], profile.member_name, profile.member_size_bytes, profile.member_crc32,
            ),
            "Expected one pinned uncompressed ePIC SD image in the ZIP",
        )
        yield archive, members[0]
        held._identity()


def _chunks(archive: ZipFile, member, start=0, stop=None) -> Iterator[bytes]:
    stop = member.file_size if stop is None else stop
    ordinary._need(0 <= start <= stop <= member.file_size, "Recovery image range is out of bounds")
    with archive.open(member) as stream:
        stream.seek(start)
        offset = start
        while offset < stop:
            count = min(ordinary.CHUNK, stop - offset)
            body = stream.read(count)
            ordinary._need(len(body) == count, "Short read from exact ePIC recovery ZIP")
            offset += count
            yield body


def _archive_report(archive: ZipFile, member, profile: PowerplaySdRecoveryProfile, *,
                    boot_contract: bool = False) -> dict:
    hasher = sha256()
    for chunk in _chunks(archive, member):
        hasher.update(chunk)
    ordinary._need(hasher.hexdigest() == profile.member_sha256, "Recovery ZIP image SHA-256 differs")
    with archive.open(member) as stream:
        if boot_contract:
            return _inspect_image(stream, profile, boot_contract=True)
        return _inspect_image(stream, profile)


def _scope(profile: PowerplaySdRecoveryProfile) -> dict:
    return {
        "board_family": "epic-umc-stm32mp153",
        "rail": profile.rail,
        "release": profile.release,
        "image_name": profile.member_name,
        "image_bytes": profile.member_size_bytes,
        "image_sha256": profile.member_sha256,
        "archive_name": profile.zip_name,
        "archive_sha256": profile.zip_sha256,
        "vendor_recovery_image": True,
        "dcentos_install_authorized": False,
        "block_device_write_authorized": False,
        "physical_boot_verified": False,
        "device_contact": "none",
        "network_contact": "none",
    }


def source_autoboot_models() -> dict[str, tuple[str, ...]]:
    """Return the exact Standard rail model/hashboard choices."""
    return {f"Antminer {name}": boards for name, boards in _ANTMINER_STANDARD_MODELS.items()}


def list_variants() -> dict:
    """Read the exact published archive pins from the bundled profile catalog."""
    return {
        "state": "epic_umc_recovery_variants_listed",
        "publisher_release_url": _PUBLISHER_RELEASE,
        "rail_selection": "explicit",
        "ordinary_file_commands": ["inspect", "prepare", "resume", "verify"],
        "qemu_model_documentation": _QEMU_DOCUMENTATION,
        "source_early_boot_documentation": _SOURCE_SD_DOCUMENTATION,
        "source_management_documentation": _SOURCE_MANAGEMENT_DOCUMENTATION,
        "source_autoboot_documentation": _SOURCE_AUTOBOOT_DOCUMENTATION,
        "source_autoboot_single_miner_models": [
            {"model": model, "hashboard_ids": list(boards), "rail": "antminer",
             "source": _ANTMINER_MODEL_SOURCE}
            for model, boards in source_autoboot_models().items()
        ],
        "variants": [
            {**_scope(profile), "label": _LABELS[profile.rail], "archive_bytes": profile.zip_size_bytes,
             "source_management_model_command": _SOURCE_MANAGEMENT_COMMAND.format(rail=profile.rail),
             "source_autoboot_verify_command": _SOURCE_AUTOBOOT_COMMAND.format(action="verify", rail=profile.rail),
             "source_autoboot_prepare_command": _SOURCE_AUTOBOOT_COMMAND.format(action="prepare", rail=profile.rail)
             + " --output <new-output-dir>"}
            for profile in PROFILES.values()
        ],
    }


def inspect_archive(path: Path, rail: str, *, boot_contract: bool = False) -> dict:
    """Check the complete vendor ZIP, its raw image and its boot geometry."""
    ordinary._require_backend()
    profile = _profile(rail)
    try:
        with ordinary._resources() as resources:
            held = _owned_file(path, profile.zip_size_bytes, resources)
            with _archive_member(held, profile) as (archive, member):
                return {**_scope(profile), **_archive_report(archive, member, profile, boot_contract=boot_contract),
                        "state": "epic_umc_recovery_archive_verified"}
    except BadZipFile as error:
        raise ValueError(f"Invalid exact ePIC UMC recovery ZIP: {error}") from error


def verify_image(path: Path, rail: str) -> dict:
    """Reopen an ordinary raw card image and compare the independent release pin."""
    ordinary._require_backend()
    profile = _profile(rail)
    with ordinary._resources() as resources:
        image = _owned_file(path, profile.member_size_bytes, resources)
        ordinary._need((image.size, image.sha) == (profile.member_size_bytes, profile.member_sha256),
                       "Raw image differs from the selected exact ePIC UMC recovery release")
        with open(f"/proc/self/fd/{image.fd}", "rb") as stream:
            layout = _inspect_image(stream, profile)
        image._identity()
        return {**_scope(profile), **layout, "state": "epic_umc_recovery_image_verified", "full_output_readback": True,
                "image_path": str(image.path)}


def prepare_image(path: Path, rail: str, output: Path, *, resume: bool = False) -> dict:
    """Materialize a pinned recovery image in a new or interrupted ordinary folder."""
    ordinary._require_backend()
    profile = _profile(rail)
    destination = ordinary._canonical(Path(output).expanduser())
    name = profile.member_name
    outcome = {"output_created": False, "existing_output_reused": False,
               "full_output_readback": False, "retained_prefix_bytes": 0}
    try:
        with ordinary._resources() as resources:
            held = _owned_file(path, profile.zip_size_bytes, resources)
            with _archive_member(held, profile) as (archive, member):
                layout = _archive_report(archive, member, profile)
                parent = ordinary._Directory(destination.parent)
                resources.append(parent)
                owner = os.fstat(parent.fd)
                ordinary._need(owner.st_uid == os.geteuid() and not owner.st_mode & 0o022,
                               "Choose an owned output parent without group or world write permission")
                parent.check()
                if not resume:
                    os.mkdir(destination.name, 0o700, dir_fd=parent.fd)
                    outcome["output_created"] = True
                directory = ordinary._Directory(destination, parent=parent)
                resources.append(directory)
                owner = os.fstat(directory.fd)
                ordinary._need(owner.st_uid == os.geteuid() and not owner.st_mode & 0o077,
                               "Choose a private owned recovery output directory")
                ordinary._lock_copy_directory(directory)
                outcome["existing_output_reused"] = resume
                existing = set(os.listdir(directory.fd))
                ordinary._need(existing <= {name}, "Recovery output directory has unexpected entries")
                chunks = partial(_chunks, archive, member)
                prefix = None
                if name in existing:
                    ordinary._need(resume, "Existing recovery image requires resume")
                    prefix = ordinary._verified_existing_prefix(
                        directory, name, profile.member_size_bytes, profile.member_sha256, chunks,
                    )
                    outcome["retained_prefix_bytes"] = prefix.st_size
                ordinary._complete_copy_file(directory, name, profile.member_size_bytes, chunks, prefix, sparse_resume=True)
                image = ordinary._File(directory, name, profile.member_size_bytes)
                resources.append(image)
                ordinary._need((image.size, image.sha) == (profile.member_size_bytes, profile.member_sha256),
                               "Complete recovery image readback differs")
                if prefix is not None:
                    ordinary._sync_resumed_files((image,), {name: prefix})
                directory.check()
                ordinary._need(set(os.listdir(directory.fd)) == {name}, "Recovery output inventory changed")
                os.fsync(directory.fd)
                os.fsync(parent.fd)
                image._identity()
                outcome["full_output_readback"] = True
                return {**_scope(profile), **layout, **outcome, "state": "epic_umc_recovery_image_prepared",
                        "image_path": str(image.path)}
    except (OSError, ValueError, BadZipFile) as error:
        outcome["partial_output_preserved"] = outcome["output_created"] or outcome["existing_output_reused"]
        if isinstance(error, ordinary.CopyError):
            outcome["failure_details"] = error.outcome
        raise ordinary.CopyError(str(error), outcome) from error
