# SPDX-License-Identifier: GPL-3.0-only

"""Prepare and verify host-only partition inputs from pinned Cvitek stock archives."""

from __future__ import annotations

from hashlib import sha256
import os
from pathlib import Path

from . import current_sd_copy as ordinary
from . import cv1835_bcb100_variant_evidence as held
from .cv1835_emmc_install_transaction import CV1835_EMMC_WINDOWS, SECTOR, _partition_payload, window_by_name
from .zynq_stock_boot_inputs import _compare, _finish_export


_STOCK_TARGET_IDS = {
    "cv1835-s19kpro": "cv-s19kpro-stock-sd2nand-components",
    "cv1835-s19xp": "cv-s19xp-stock-sd2nand-components",
    "cv1835-s19jxp": "cv-s19jxp-stock-sd2nand-components",
    "cv1835-s19pro": "cv-s19pro-stock-sd2nand-components",
}
SUPPORTED_TARGETS = tuple(_STOCK_TARGET_IDS)
RECEIPT = "cvitek-emmc-inputs.json"
_PARTITION_MEMBERS = {"boot.emmc": "kernel", "minerfs.gz": "minerfs", "sig.bin": "sig"}
BOUNDARIES = {"device_contact": "none", "install_authorized": False, "standalone_sd_disk_image": False}


def _pin(data: bytes) -> dict:
    return {"bytes": len(data), "sha256": sha256(data).hexdigest()}


def _stock_members(board_target: str, archive: bytes) -> tuple[dict, dict[str, bytes]]:
    selected = _STOCK_TARGET_IDS.get(board_target)
    ordinary._need(selected is not None, "Select an exact supported stock Cvitek recovery target")
    profile, = (row for row in held._RECOVERY_PROFILES if row.evidence_id == selected)
    evidence, source = held._inspect_recovery_archive(archive, profile)
    expected_starts = tuple((window.name, window.start_lba) for window in CV1835_EMMC_WINDOWS)
    ordinary._need(evidence.partition_start_lbas == expected_starts,
                   "Stock Cvitek GPT starts differ from the eMMC partition contract")
    members: dict[str, bytes] = {}
    partitions = []
    for descriptor in evidence.cimg_members:
        role = _PARTITION_MEMBERS.get(descriptor.member)
        if role is None:
            continue
        window = window_by_name(role)
        container = source[descriptor.member]
        payload = _partition_payload(window, container)
        decoded = f"{window.part}-{role}.bin"
        members[descriptor.member], members[decoded] = container, payload
        partitions.append({
            "partition": window.part, "role": role, "start_lba": descriptor.destination_lba,
            "capacity_bytes": window.size_bytes, "inner_crc32": descriptor.crc32,
            "container": {"filename": descriptor.member, **_pin(container)},
            "payload": {"filename": decoded, **_pin(payload)},
        })
    receipt = {
        "schema": "dcentos.cvitek-emmc-stock-inputs/v1", "board_target": board_target,
        "model": evidence.model, "minerfs_identity_state": evidence.minerfs_identity_state,
        "evidence_id": evidence.evidence_id,
        "source_archive": {"filename": profile.relative_path.name, **_pin(archive)},
        "sector_bytes": SECTOR, "partitions": partitions, **BOUNDARIES,
    }
    return receipt, members


def process_stock_emmc_inputs(board_target: str, source: Path, action: str, directory: Path | None = None) -> dict:
    """Authenticate the original archive and manage an ordinary recovery input directory."""
    ordinary._need(ordinary._backend_available(), "Cvitek stock inputs require the Linux anchored-file backend")
    ordinary._need(action in ("inspect", "prepare", "resume", "verify"), "Unknown Cvitek stock input action")
    ordinary._need((directory is None) == (action == "inspect"), "Supply an output directory for prepare, resume or verify")
    source = ordinary._canonical(source.expanduser())
    if directory is not None:
        directory = ordinary._canonical(directory.expanduser())
    outcome = {}
    with ordinary._resources() as resources:
        source_parent = ordinary._Directory(source.parent)
        resources.append(source_parent)
        archive = ordinary._File(source_parent, source.name, held.MAX_HELD_ARTIFACT_BYTES)
        resources.append(archive)
        receipt, members = _stock_members(board_target, b"".join(archive.chunks()))
        archive.check()
        if action in ("prepare", "resume"):
            parent = ordinary._Directory(directory.parent)
            resources.append(parent)
            info = os.fstat(parent.fd)
            ordinary._need(info.st_uid == os.geteuid() and not info.st_mode & 0o022, "Owned output directory parent required")
            parent.check()
            if action == "prepare":
                os.mkdir(directory.name, 0o700, dir_fd=parent.fd)
            output = ordinary._Directory(directory, parent=parent)
            resources.append(output)
            outcome = _finish_export(output, parent, archive, members, RECEIPT, ordinary._encoded(receipt), resources,
                                     resume=action == "resume")
        elif action == "verify":
            output = ordinary._Directory(directory)
            resources.append(output)
            _compare(output, {**members, RECEIPT: ordinary._encoded(receipt)}, resources)
        archive.check()
    return {"state": "stock_emmc_inputs_verified", "action": action, "receipt": receipt,
            "output_readback_matches": action != "inspect", "directory": str(directory) if directory else None,
            **BOUNDARIES, **outcome}
