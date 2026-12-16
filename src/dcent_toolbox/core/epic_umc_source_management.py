# SPDX-License-Identifier: GPL-3.0-only
"""Verify exact ordinary-file ePIC UMC development SD bundles."""

from __future__ import annotations

from functools import partial
from hashlib import sha256
import json
import os
from pathlib import Path
import re
from uuid import UUID

from . import current_sd_copy as ordinary
from . import epic_umc_sd_recovery as recovery
from .epic_umc_root_handoff import ALIASES as _ALIASES, RAM_HANDOFF, ROOT_BYTES as _ROOT_BYTES, ROOT_IMAGE as _ROOT
from .epic_umc_root_handoff import boot_command, verify_native_memory


_RECEIPT = "SOURCE-SD.json"
_IMAGE = "epic-umc-source-management.img"
_AUTO_RECEIPT = "AUTOBOOT-SD.json"
_AUTO_IMAGE = "epic-umc-source-autoboot.img"
_FIP = "fip.bin"
_LOADER = "u-boot-nodtb.bin"
_CONTROL_TREE = "u-boot.dtb"
_CONFIG = "UBOOT.config"
_PREPARATION = "PREPARATION.json"
_SOURCE_COMMIT = "f8917a01b48e0f3bc4595cb39e2d5431774004d5"
_SOURCE_ARCHIVE = {"bytes": 25_608_821, "sha256": "7a2951176066f8aa7e669549ffff6819402c13663497e76dbb7d881b044e1590"}
_FSBL = {"bytes": 217_533, "sha256": "070c4b8ee49e23a0905e0cdaf53d3c27bd5aa3cc7bd50208d89015fff50ae5e7"}
_SECTOR = 512


def _partition_matches(image, partition, file=None):
    start = partition["first_lba"] * _SECTOR
    end = start + partition["size_bytes"]
    payload_end = start
    if file is not None:
        payload_end = start + file.size
        ordinary._need(payload_end <= end, f"{file.name} exceeds its GPT partition")
        digest = sha256()
        for chunk in image.chunks(start, payload_end):
            digest.update(chunk)
        ordinary._need(digest.hexdigest() == file.sha, f"{file.name} differs from the embedded partition")
    for chunk in image.chunks(payload_end, end):
        ordinary._need(chunk.count(0) == len(chunk), f"Unexpected data outside the {partition['name']} payload")


def verify_source_management(directory: Path, rail: str, receipt_sha256: str) -> dict:
    """Hold producer outputs throughout full independent digest and layout readback."""
    return _verify_source_sd(directory, rail, receipt_sha256, autoboot=False)


def verify_source_autoboot(directory: Path, rail: str, receipt_sha256: str, *,
                           model: str | None = None, hashboard: str | None = None) -> dict:
    """Verify the exact guarded removable SD profile and its compiled loader."""
    return _verify_source_sd(directory, rail, receipt_sha256, autoboot=True,
                             binding=_model_binding(rail, model, hashboard))


def prepare_source_autoboot(directory: Path, rail: str, receipt_sha256: str, output: Path, *,
                            model: str | None = None, hashboard: str | None = None, resume: bool = False) -> dict:
    """Copy a verified autoboot bundle or complete its verified local prefixes."""
    return _verify_source_sd(directory, rail, receipt_sha256, autoboot=True,
                             output=output, resume=resume, binding=_model_binding(rail, model, hashboard))


def _model_binding(rail, model, hashboard):
    ordinary._need((model is None) == (hashboard is None), "Supply both --model and --hashboard for an exact binding")
    return recovery.source_autoboot_model(rail, model, hashboard) if model is not None else None


def _preparation_receipt(receipt, result, binding):
    return (json.dumps({
        "schema": "dcentos.epic-umc-autoboot-preparation/v1",
        "rail": result["rail"], "producer_receipt_sha256": receipt.sha,
        "image_sha256": result["image_sha256"], "model_binding": binding,
    }, indent=2, sort_keys=True) + "\n").encode("ascii")


def _copy_verified_autoboot(output, receipt, files, result, resources, *, resume, binding):
    destination = ordinary._canonical(Path(output).expanduser())
    source = receipt.directory.path
    ordinary._need(destination != source and source not in destination.parents,
                   "Preparation output must be outside the original bundle")
    parent = ordinary._Directory(destination.parent)
    resources.append(parent)
    owner = os.fstat(parent.fd)
    ordinary._need(owner.st_uid == os.geteuid() and not owner.st_mode & 0o022,
                   "Choose an owned output parent without group or world write permission")
    parent.check()
    request = _preparation_receipt(receipt, result, binding)
    # The request binds a resume before media is written. The producer receipt
    # follows the last verified payload so a partial copy cannot verify as media.
    known = {_PREPARATION: (len(request), sha256(request).hexdigest(), partial(ordinary._bytes_chunks, request))}
    known.update({item.name: (item.size, item.sha, item.chunks) for item in (*files, receipt)})
    created = False
    reused = False
    try:
        if not resume:
            os.mkdir(destination.name, 0o700, dir_fd=parent.fd)
            created = True
        directory = ordinary._Directory(destination, parent=parent)
        resources.append(directory)
        owner = os.fstat(directory.fd)
        ordinary._need(owner.st_uid == os.geteuid() and not owner.st_mode & 0o077,
                       "Choose an owned private preparation directory")
        ordinary._lock_copy_directory(directory)
        reused = resume
        existing = set(os.listdir(directory.fd))
        ordinary._need(existing <= known.keys() if resume else not existing,
                       "Autoboot preparation output contains unexpected entries")
        prefixes = {name: ordinary._verified_existing_prefix(directory, name, *known[name])
                    for name in sorted(existing)}
        if existing - {_PREPARATION}:
            ordinary._need(_PREPARATION in prefixes and prefixes[_PREPARATION].st_size == len(request),
                           "The exact preparation request must be complete before resuming bundle files")
        prepared = []
        for name, (size, digest, chunks) in known.items():
            ordinary._complete_copy_file(directory, name, size, chunks, prefixes.get(name), sparse_resume=True)
            item = ordinary._File(directory, name, size)
            resources.append(item)
            ordinary._need((item.size, item.sha) == (size, digest), f"Complete readback failed for {name}")
            prepared.append(item)
        ordinary._sync_resumed_files(prepared, prefixes)
        for item in (*prepared, *files, receipt):
            item._identity()
        ordinary._need(set(os.listdir(directory.fd)) == known.keys(), "Autoboot preparation output inventory changed")
        os.fsync(directory.fd)
        os.fsync(parent.fd)
    except (OSError, ValueError) as error:
        if isinstance(error, ordinary.CopyError):
            raise
        raise ordinary.CopyError(str(error), {"partial_output_preserved": created or reused,
                                             "output_directory": str(destination)}) from error
    return {**result, "state": "epic_umc_source_autoboot_sd_resumed" if resume else "epic_umc_source_autoboot_sd_prepared",
            "source_image_path": result["image_path"], "image_path": str(destination / _AUTO_IMAGE),
            "output_directory": str(destination), "model_binding": binding,
            "retained_prefix_bytes": {name: prefix.st_size for name, prefix in prefixes.items()}}


def _verify_loader(report, media):
    roles, tree = recovery._fip_roles(b"".join(media[_FIP].chunks()))
    ordinary._need(roles == report.get("fip_roles"), "Autoboot FIP roles differ from the pinned receipt")
    for role, name in (("bl33", _LOADER), ("hw_config", _CONTROL_TREE)):
        item = media[name]
        ordinary._need((item.size, item.sha) == (roles[role]["bytes"], roles[role]["sha256"]),
                       f"{name} differs from its compiled FIP role")
    for (alias, controller), width in zip(_ALIASES.items(), (4, 8)):
        node = tree.require_node(controller)
        ordinary._need(tree.ascii_string("/aliases", alias) == controller
                       and tree.ascii_string(controller, "status") == "okay"
                       and tree.u32_cells(controller, "bus-width") == (width,)
                       and (node.property("non-removable") is not None) == (alias == "mmc1"),
                       "Autoboot control DTB differs from the removable SD and eMMC identities")
    command = report.get("boot_command")
    ordinary._need(isinstance(command, str) and 0 < len(command) <= 8192 and command.isascii(),
                   "Invalid autoboot command in the pinned receipt")
    if report.get("root_handoff") == RAM_HANDOFF:
        verify_native_memory(tree)
        try:
            expected_command = boot_command(report)
        except (KeyError, TypeError) as error:
            raise ValueError("Incomplete RAM-root boot inputs in the pinned receipt") from error
        ordinary._need(command == expected_command, "Compiled RAM-root handoff differs from the checked SD extent")
    loader = b"".join(media[_LOADER].chunks())
    config = b"".join(media[_CONFIG].chunks()).decode("ascii").splitlines()
    ordinary._need(b"bootcmd=" + command.encode("ascii") + b"\0" in loader
                   and f"CONFIG_BOOTCOMMAND={json.dumps(command)}" in config
                   and "CONFIG_USE_BOOTCOMMAND=y" in config and "CONFIG_ENV_IS_NOWHERE=y" in config,
                   "Autoboot command or volatile environment differs from the compiled profile")


def _verify_source_sd(directory: Path, rail: str, receipt_sha256: str, *, autoboot: bool,
                      output: Path | None = None, resume: bool = False, binding: dict | None = None) -> dict:
    ordinary._need(ordinary._backend_available(), "Source SD verification requires the Linux anchored-file backend")
    profile = recovery._profile(rail)
    receipt_name, image_name = (_AUTO_RECEIPT, _AUTO_IMAGE) if autoboot else (_RECEIPT, _IMAGE)
    flavor = "autoboot" if autoboot else "management"
    expected_state = "source_built_removable_sd_autoboot_prepared" if autoboot else "source_built_management_sd_prepared"
    maxima = {image_name: profile.member_size_bytes, _ROOT: _ROOT_BYTES, _FIP: 2 * ordinary.CHUNK}
    if autoboot:
        maxima.update({_LOADER: 2 * ordinary.CHUNK, _CONTROL_TREE: 128 * 1024, _CONFIG: 128 * 1024})
    ordinary._need(re.fullmatch("[0-9a-fA-F]{64}", receipt_sha256),
                   f"Supply the independently obtained SHA-256 of {receipt_name}")
    directory = Path(directory).expanduser()
    with ordinary._resources() as resources:
        parent = ordinary._Directory(directory)
        resources.append(parent)
        receipt = ordinary._File(parent, receipt_name, 16 * 1024)
        resources.append(receipt)
        ordinary._need(receipt.sha == receipt_sha256.lower(), "Source SD receipt differs from the independent pin")
        receipt_bytes = b"".join(receipt.chunks())
        ordinary._need(sha256(receipt_bytes).hexdigest() == receipt.sha, "Source SD receipt changed during verification")
        report = json.loads(receipt_bytes)
        ordinary._need(isinstance(report, dict), "Expected a source SD receipt record")
        schema = report.get("schema")
        ram_handoff = autoboot and schema == "dcentos.epic-umc-source-autoboot-sd/v2"
        ordinary._need((ram_handoff or schema == f"dcentos.epic-umc-source-{flavor}-sd/v1")
                       and report.get("state") == expected_state
                       and report.get("board_family") == "epic-umc-stm32mp153", f"Expected a source {flavor} SD receipt")
        root = report.get("management_root")
        ordinary._need(isinstance(root, dict) and root.get("rail") == rail,
                       "Source management SD receipt differs from the selected exact rail")
        ordinary._need(report.get("secondary_root_slot_empty") is True, "Expected an empty secondary root slot")
        if autoboot:
            stages = report.get("source_stage_inputs")
            ordinary._need(report.get("root_handoff") == (RAM_HANDOFF if ram_handoff else None)
                           and (not ram_handoff or root.get("verified_ram_root_supported") is True),
                           "Source autoboot receipt differs from the Linux root handoff profile")
            ordinary._need(report.get("source_uboot_commit") == _SOURCE_COMMIT
                           and report.get("source_archive") == _SOURCE_ARCHIVE
                           and report.get("control_aliases") == _ALIASES
                           and isinstance(stages, dict) and stages.get("tf-a.stm32") == _FSBL
                           and root.get("witness_signature_verified") is True
                           and report.get("permits_hardware_publication") is False,
                           "Source autoboot receipt differs from the reviewed development profile")
        else:
            ordinary._need(report.get("source_loader_default") == "serial marker only",
                           "Source SD receipt differs from the development management layout")
        files = report.get("files")
        ordinary._need(isinstance(files, dict) and files.keys() == maxima.keys(),
                       f"Unexpected source {flavor} SD receipt file inventory")
        media = {}
        for name, maximum in maxima.items():
            item = ordinary._File(parent, name, maximum)
            resources.append(item)
            ordinary._need(files[name] == {"bytes": item.size, "sha256": item.sha}, f"{name} differs from the pinned receipt")
            media[name] = item

        image, filesystem, fip = (media[name] for name in (image_name, _ROOT, _FIP))
        ordinary._need(image.size == profile.member_size_bytes and filesystem.size == _ROOT_BYTES,
                       "Source management SD image or root size differs")
        with open(f"/proc/self/fd/{image.fd}", "rb") as stream:
            layout = recovery._inspect_image(stream, profile)
        _, _, fip_partition, root_partition, secondary = layout["partitions"]
        root_guid = UUID(bytes_le=os.pread(image.fd, 16, 2 * _SECTOR + 3 * 128 + 16))
        ordinary._need(str(root_guid) == root.get("root_partition_guid"), "Source SD root PARTUUID differs from the receipt")
        for partition, payload in ((fip_partition, fip), (root_partition, filesystem), (secondary, None)):
            _partition_matches(image, partition, payload)
        if autoboot:
            for partition in layout["partitions"][:2]:
                start = partition["first_lba"] * _SECTOR
                size = partition["size_bytes"]
                stage = os.pread(image.fd, size, start)
                length = _FSBL["bytes"]
                ordinary._need(len(stage) == size and size >= length
                               and sha256(stage[:length]).hexdigest() == _FSBL["sha256"]
                               and not any(stage[length:]), "Autoboot TF-A stage differs from its source pin")
            _verify_loader(report, media)
        for item in (receipt, *media.values()):
            item._identity()
        result = {
            "state": f"epic_umc_source_{flavor}_sd_verified", "rail": rail, "board_family": report["board_family"],
            "image_path": str(image.path), "image_sha256": image.sha, "receipt_sha256": receipt.sha,
            "gpt_crc_and_backup_verified": True, "full_output_readback": True, "secondary_root_slot_empty": True,
            "source_loader_default": "guarded removable SD" if autoboot else report["source_loader_default"],
            "physical_boot_verified": False,
            "block_device_write_authorized": False, "device_contact": "none", "network_contact": "none",
        }
        if ram_handoff:
            result["root_handoff"] = RAM_HANDOFF
        if output is not None:
            return _copy_verified_autoboot(output, receipt, list(media.values()), result, resources,
                                            resume=resume, binding=binding)
        if binding is not None:
            expected = _preparation_receipt(receipt, result, binding)
            preparation = ordinary._File(parent, _PREPARATION, 16 * 1024)
            resources.append(preparation)
            ordinary._need((preparation.size, preparation.sha) == (len(expected), sha256(expected).hexdigest()),
                           "Preparation receipt differs from the requested model and hashboard")
            result.update(model_binding=binding, preparation_binding_verified=True)
        return result
