# SPDX-License-Identifier: GPL-3.0-only
"""Verify pinned Bitmain Amlogic stock packages and preserve their signed bytes."""

from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from dcent_toolbox.bmu import BmuSingleHeader, verify_bmu
from dcent_toolbox.core import current_sd_copy as ordinary, zynq_stock_boot_inputs as zynq
from dcent_toolbox.core.am3_bb_merged_stock_boot_inputs import _ROOT
from dcent_toolbox.core.am3_bb_stock_recovery_auth import ROOT_ID
from dcent_toolbox.core.stock_nand_writer_contract import BB_ROOT_PUBKEY_SHA256


def verify_rooted_amlogic_bmu(path: Path, subtype: str):
    """Verify the exact subtype and complete OEM signature chain."""
    ordinary._need(sha256(_ROOT).hexdigest() == BB_ROOT_PUBKEY_SHA256, "Pinned Bitmain OEM public key required")
    report = verify_bmu(path, scheme="single_bmu", miner_type=subtype,
                        root_keys={ROOT_ID: _ROOT}, root_key_ids=[ROOT_ID])
    proof = report.single_bmu
    ordinary._need(proof is not None and proof.chain_ok() and proof.root_key_id == ROOT_ID
                   and proof.miner_type_match is True and report.overall_status() == "PASS_SINGLE_BMU",
                   f"Independently rooted {subtype} OEM signature chain required")
    return report


def authenticate_opaque_stock_package(held, profile):
    """Read an exact single BMU or selected merge member and pin its portable roles."""
    ordinary._need({"bytes": held.size, "sha256": held.sha} == profile.source_pin,
                   "Complete Amlogic stock release pin required")
    selected = None
    if profile.merge is None:
        raw = b"".join(held.chunks())
        ordinary._need(zynq._pin(raw) == profile.source_pin, "Complete Amlogic stock source snapshot differs")
    else:
        raw, selected = zynq._selected_inner_bmu(held, profile.merge, profile.subtype, family="Amlogic")
    with TemporaryDirectory(prefix="amlogic-stock-") as temporary:
        snapshot = Path(temporary) / "source.bmu"
        snapshot.write_bytes(raw)
        proof = verify_rooted_amlogic_bmu(snapshot, profile.subtype).single_bmu
        ordinary._need(snapshot.read_bytes() == raw, "Exact Amlogic stock snapshot differed after verification")
        if profile.header_firmware_version is not None:
            ordinary._need(proof.firmware_version == profile.header_firmware_version,
                           f"Expected {profile.label} stock header version")

    header = BmuSingleHeader.from_bytes(raw[:2048])
    ordinary._need(tuple((part.name, part.type_id) for part in header.files) == (("datafile", 9),),
                   "Expected exactly one signed opaque Amlogic datafile")
    part, = header.files
    members = {
        "update.bmu": raw,
        "datafile": raw[part.data_offset:part.data_offset + part.size],
        "datafile.sig": raw[part.sig_offset:part.sig_offset + 256],
        "miner.pem": header.miner_pem, "miner.pem.sig": header.pem_signature,
    }
    receipt = {
        "schema": profile.schema, "board_target": profile.target, "stock_subtype": profile.subtype,
        "stock_control_family": "Amlogic", "stock_release": profile.release, "source_bmu": profile.source_pin,
        "whole_container_and_component_signatures_verified": selected is None,
        "bundled_root": ROOT_ID, "public_key_sha256": BB_ROOT_PUBKEY_SHA256,
        "verified_signed_components": ["datafile"],
        "datafile_interpretation": "opaque_signed_payload", "boot_roles_separately_authenticated": False,
        "files": {name: zynq._pin(body) for name, body in sorted(members.items())},
        "proof_scope": "authenticated ordinary Amlogic stock package and opaque datafile",
        "boot_or_install_authority": False, "resident_loader_admission_verified": False,
        "physical_boot_verified": False, "device_contact": "none", "network_contact": "none",
    }
    if selected is not None:
        receipt.update(outer_merge_custody_verified=True, selected_inner_bmu=selected,
                       selected_inner_bmu_and_component_signatures_verified=True)
    held.check()
    return receipt, members
