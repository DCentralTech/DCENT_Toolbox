# SPDX-License-Identifier: GPL-3.0-only
"""Authenticate and export exact public S23e build inputs, never install media.

BMU authentication belongs to the existing bundled-root verifier. Output
manifests are local receipts, never trust anchors; readback requires the
original authenticated BMU again. No updater, target tool or device runs.
"""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
from pathlib import Path

from dcent_toolbox.bmu import BmuSingleHeader, verify_bmu
from dcent_toolbox.bmu.zynq_boot_inspect import inspect_zynq_bmu_boot

from .current_sd_copy import _Directory, _File, _require_backend, _resources, _write
from .native_sd_image import _open_regular, _regular
from .uboot_legacy_image import parse_uboot_legacy_image
from .zynq_stock_boot_inputs import StockBootProfile, _produce

TARGET = "am2-s23e-u2h"
SUBTYPE = "zynq7007_U2HB83XXX"
SCHEMA = "dcentos.s23e-u2h-authenticated-stock-inputs/v1"
PUBLIC_BMU = (19625854, "ae5c7ba7ad9fc676ed3440ce1e10db314fa9627c1d917e7d4fd3f229652458d1")
MAX_BMU_BYTES = 32 * 1024**2
COMPONENTS = ("BOOT.bin", "devicetree.dtb", "uImage")
MANIFEST = "S23E-INPUTS.json"
STOCK_BOOT_PROFILE = StockBootProfile(
    target=TARGET, subtype=SUBTYPE, source_bytes=PUBLIC_BMU[0], source_sha256=PUBLIC_BMU[1],
    release="20260921", label="S23e U2H FR-1.8", identifier="s23e_u2h_fr18", receipt=MANIFEST, schema=SCHEMA,
)


class S23eInputExportError(ValueError):
    """Retain partial ordinary-file publication without claiming acceptance."""
    def __init__(self, message, outcome):
        super().__init__(message)
        self.outcome = outcome


def _need(condition, message):
    if not condition:
        raise ValueError(message)


def _pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def _metadata(info):
    return tuple(getattr(info, name) for name in
                 ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns"))


def _encoded(document):
    return (json.dumps(document, indent=2, sort_keys=True) + "\n").encode()


def _authenticate_snapshot(raw):
    # The verifier is path-based. Give it the held bytes and read back the
    # private snapshot before interpreting any boot payload.
    with tempfile.TemporaryDirectory(prefix="dcent-s23e-auth-") as work:
        snapshot = Path(work) / "source.bmu"
        with snapshot.open("xb") as stream:
            stream.write(raw)
        checked = _regular(snapshot, MAX_BMU_BYTES)
        report = verify_bmu(snapshot, miner_type=SUBTYPE)
        with _open_regular(snapshot, checked) as stream:
            _need(stream.read(MAX_BMU_BYTES + 1) == raw, "BMU authentication snapshot changed")
        _need(report.overall_status() == "PASS_SINGLE_BMU" and report.single_bmu is not None
              and report.single_bmu.chain_ok() and report.single_bmu.miner_type_match is True,
              "Complete trusted S23e stock BMU signature chain required: " + report.overall_status())
    _need((len(raw), _pin(raw)["sha256"]) == PUBLIC_BMU,
          "This S23e input profile covers only the exact qualified public FR-1.8 artifact")
    boot = json.loads(_encoded(inspect_zynq_bmu_boot(raw)))
    header = BmuSingleHeader.from_bytes(raw[:2048])
    bodies = {}
    for component in header.files:
        if component.name in COMPONENTS:
            bodies[component.name] = raw[component.data_offset:component.data_offset + component.size]
            bodies[component.name + ".sig"] = raw[component.sig_offset:component.sig_offset + 256]
    _need(all(name in bodies for name in COMPONENTS), "Authenticated boot inputs missing")
    kernel = parse_uboot_legacy_image(bodies["uImage"])
    bodies["stock-kernel.zImage"] = kernel.payload
    bodies["miner.pem"] = header.miner_pem
    bodies["miner.pem.sig"] = header.pem_signature
    verified = report.single_bmu
    document = {
        "schema": SCHEMA, "board_target": TARGET, "stock_subtype": SUBTYPE,
        "source_bmu": _pin(raw), "stock_version": verified.firmware_version,
        "authentication": {"verifier": "existing bundled-root BMU chain",
            "root_key_id": verified.root_key_id, "miner_certificate_verified": True,
            "all_component_signatures_verified": True, "master_signature_verified": True,
            "miner_type_match": True},
        "files": {name: _pin(body) for name, body in sorted(bodies.items())},
        "derived_files": {"stock-kernel.zImage": {
            "source": "uImage", "offset": 64, "signature_file": None,
            "detail": "CRC-checked kernel payload derived from the authenticated uImage; its signature remains attached only to uImage"}},
        "excluded_vendor_components": [file.name for file in header.files if file.name not in COMPONENTS],
        "structural_inspection": boot,
        "proof_scope": "authenticated_vendor_build_inputs_only",
        "install_authorized": False, "device_write_authorized": False,
        "bootable_sd_image": False, "vendor_updater_exported": False,
        "physical_controller_identity_verified": False, "physical_boot_verified": False,
        "resident_loader_signature_admission_verified": False,
        "retained_loader_model_boundary": {
            "scope": "exact stock post-FSBL U-Boot CPU model, not physical hardware",
            "observation": "stock FAT loads and kernel CRC passed; read kernel sig fail!!! before Linux",
            "implication": "BMU component authentication does not establish resident-loader acceptance of a changed first-party runtime"},
        "next_step": "Use stock-kernel.zImage and devicetree.dtb as authenticated inputs to the separately qualified first-party ext2 CPU-model builder. A first-party runtime and legitimate loader admission are separate prerequisites for any physical SD installation.",
        "device_contact": "none", "network_contact": "none", "vendor_code_executed": False,
    }
    return document, bodies


def _verified_inputs(path):
    path = Path(path).absolute()
    _need(path == path.resolve(), "Direct ordinary stock BMU input required")
    before = _regular(path, MAX_BMU_BYTES)
    with _open_regular(path, before) as source:
        opened = os.fstat(source.fileno())
        raw = source.read(MAX_BMU_BYTES + 1)
        _need(len(raw) == opened.st_size, "Stock BMU input changed while reading")
        document, bodies = _authenticate_snapshot(raw)
        source.seek(0)
        _need(source.read(MAX_BMU_BYTES + 1) == raw
              and _metadata(os.fstat(source.fileno())) == _metadata(opened)
              and os.path.samestat(opened, path.lstat()),
              "Original stock BMU changed during authentication/inspection")
    return document, bodies


def _authenticate_held(source_file, _profile):
    return _authenticate_snapshot(b"".join(source_file.chunks()))


def process_stock_boot_inputs(target, source, action, directory=None):
    """Run the installed ordinary-file stock workflow for this exact release."""
    _need(target == TARGET, "An exact S23e U2H boot-input target is required")
    return _produce(source, directory, action, profiles=(STOCK_BOOT_PROFILE,), authenticate=_authenticate_held)


def inspect_s23e_sd_inputs(path):
    """Authenticate the entire exact BMU before its boot/DTB payload inspection."""
    document, _ = _verified_inputs(path)
    return document


def verify_s23e_sd_inputs(path, output):
    """Reauthenticate the original BMU and independently check each output byte."""
    _require_backend()
    document, bodies = _verified_inputs(path)
    expected = dict(bodies, **{MANIFEST: _encoded(document)})
    with _resources() as resources:
        directory = _Directory(output)
        resources.append(directory)
        _need(set(os.listdir(directory.fd)) == set(expected), "S23e export namespace differs")
        for name, body in expected.items():
            item = _File(directory, name, max(1, len(body)))
            resources.append(item)
            _need(item.size == len(body) and item.sha == _pin(body)["sha256"],
                  "S23e exported input differs: " + name)
            item.check()
        directory.check()
    return document


def export_s23e_sd_inputs(path, output):
    """Publish only authenticated build inputs in a new Linux ordinary folder.

    Portable inspection remains available elsewhere. Anchored output ownership,
    exclusive writes and independent readback reuse the existing Linux backend.
    Partial failures leave their owned directory and report no accepted export.
    """
    outcome = {"accepted": False, "output_created": False, "files_synced": 0,
               "directory_fsync_completed": False, "parent_fsync_completed": False}
    try:
        _require_backend()
        document, bodies = _verified_inputs(path)
        output = Path(output).absolute()
        _need(output == output.resolve(), "Direct ordinary export output required")
        with _resources() as resources:
            parent = _Directory(output.parent)
            resources.append(parent)
            info = os.fstat(parent.fd)
            _need(info.st_uid == os.geteuid() and not info.st_mode & 0o022,
                  "Owned output parent without group/world write permission required")
            parent.check()
            os.mkdir(output.name, 0o700, dir_fd=parent.fd)
            outcome["output_created"] = True
            directory = _Directory(output, parent=parent)
            resources.append(directory)
            for name, body in dict(bodies, **{MANIFEST: _encoded(document)}).items():
                _write(directory, name, (body,))
                outcome["files_synced"] += 1
            observed = verify_s23e_sd_inputs(path, output)
            _need(observed == document, "S23e source or output changed during export")
            directory.check()
            os.fsync(directory.fd)
            outcome["directory_fsync_completed"] = True
            os.fsync(parent.fd)
            outcome["parent_fsync_completed"] = True
        outcome["accepted"] = True
        return {"document": document, "output_directory": str(output), "export_outcome": outcome}
    except (OSError, ValueError) as error:
        raise S23eInputExportError(str(error), outcome) from error
