# SPDX-License-Identifier: GPL-3.0-only
"""Verify and preserve the exact held BBCtrl stock recovery input tree."""

import io
import json
from pathlib import Path
import stat
import tempfile
import zipfile

from dcent_toolbox.bmu import BmuSingleHeader

from .am3_bb_install_evidence import _profile, _stock_archive_members
from .classic_aml_candidate import cpio_entries, gunzip
from .uboot_legacy_image import parse_uboot_legacy_image
from .zynq_stock_boot_inputs import StockBootProfile, _pin, _produce

S19J_TARGET = "am3-bb-s19j"
S19J_HASHBOARD = "BHB42701"
_S19J_MINERFS_SHA256 = "02e7ca8dd6a98dab697a09b474417612c8e149846f03f7fe6c5e07f95db3776a"
_S19J_TOPOLOGY_SHA256 = "2f8a871055018a25e721e1e63f1058935cdd47098c853ba3aba0dfef14c1e9b6"


def _profile_for(target: str, model: str, identifier: str, release: str = "20210622") -> StockBootProfile:
    evidence = _profile(target)
    assert evidence.stock_archive_size is not None and evidence.stock_archive_sha256 is not None
    return StockBootProfile(
        target=target,
        subtype="BBCtrl",
        source_bytes=evidence.stock_archive_size,
        source_sha256=evidence.stock_archive_sha256,
        release=release,
        label=f"{model} BBCtrl {release} stock recovery ZIP",
        identifier=f"{identifier}_bbctrl_{release}",
        receipt=f"{identifier.upper()}-BBCTRL-{release}-BOOT-INPUTS.json",
        schema=f"dcentos.bbctrl-{release}-stock-recovery-inputs/v1",
    )


_PROFILES = {
    profile.target: profile
    for profile in (
        _profile_for(S19J_TARGET, "S19j", "s19j"),
        _profile_for("am3-bb-s19jpro", "S19j Pro", "s19jpro"),
        _profile_for("am3-bb-s19j-plus", "S19j+", "s19jplus", "20221226"),
    )
}
SUPPORTED_TARGETS = tuple(_PROFILES)


def _s19j_stock_topology(roles: dict[str, bytes]) -> dict:
    from .am3_bb_stock_recovery_auth import verify_stock_signatures

    with tempfile.TemporaryDirectory(prefix="s19j-stock-topology-") as scratch:
        signatures = verify_stock_signatures(S19J_TARGET, roles, Path(scratch))
    raw = roles["bin/update.bmu"]
    header = BmuSingleHeader.from_bytes(raw[:2048])
    part, = [part for part in header.files if part.name == "minerfs.image.gz"]
    member = raw[part.data_offset:part.data_offset + part.size]
    if _pin(member)["sha256"] != _S19J_MINERFS_SHA256:
        raise ValueError("Exact signed S19j BBCtrl miner filesystem required")
    ramdisk = parse_uboot_legacy_image(member)
    entries = cpio_entries(gunzip(ramdisk.payload, 32 * 1024**2))
    fields, topology = entries.get("etc/topol.conf", (None, b""))
    if fields is None or not stat.S_ISREG(fields[1]) or _pin(topology)["sha256"] != _S19J_TOPOLOGY_SHA256:
        raise ValueError("Exact signed S19j BBCtrl stock topology required")
    row = json.loads(topology)
    if row.get("machine") != S19J_HASHBOARD:
        raise ValueError("Expected the exact S19j BBCtrl stock hashboard entry")
    asic, chain = row["asic"], row["chain"]
    return {
        "stock_hashboard_selectors": [S19J_HASHBOARD],
        "stock_geometry": {
            S19J_HASHBOARD: {
                "asic": asic["asic_id"], "address_interval": asic["asic_addr_interval"],
                "chips_per_chain": chain["chain_asic_num"], "declared_slots": chain["chain_num"],
                "processor_literal": row["processor"]["type"], "stock_psu_family": row["power"]["type"],
                "pic_type": chain["pic"]["type"],
            },
        },
        "source_bmu_path": "bin/update.bmu", "source_bmu_sha256": _pin(raw)["sha256"],
        "source_component": "minerfs.image.gz", "source_component_sha256": _S19J_MINERFS_SHA256,
        "topology_path": "/etc/topol.conf", "topology_sha256": _S19J_TOPOLOGY_SHA256,
        "stock_signature_verification": signatures,
        "physical_controller_binding_verified": False,
    }


def _authenticate(held, profile):
    raw = b"".join(held.chunks())
    if _pin(raw) != profile.source_pin:
        raise ValueError("Complete BBCtrl recovery ZIP snapshot differs from the exact stock release")
    evidence = _profile(profile.target)
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            stock_files = _stock_archive_members(archive, evidence, collect=True)
    except (RuntimeError, zipfile.BadZipFile) as error:
        raise ValueError(f"BBCtrl stock recovery ZIP cannot be read: {error}") from error

    # The ordinary export uses a flat namespace. Keep the source SD paths
    # alongside the exact exported bytes for recovery and independent readback.
    source_paths = {path: path.rsplit("/", 1)[-1] for path in stock_files}
    members = {source_paths[path]: body for path, body in stock_files.items()}
    held.check()
    receipt = {
        "schema": profile.schema,
        "board_target": profile.target,
        "stock_subtype": profile.subtype,
        "stock_release": profile.release,
        "source_archive": profile.source_pin,
        "model_selection_uses_exact_qualified_release_digest": True,
        "source_archive_pin_verified": True,
        "whole_container_and_component_signatures_verified": False,
        "stock_sd_paths": source_paths,
        "files": {name: _pin(body) for name, body in members.items()},
        "stock_recovery_can_write_nand_on_boot": True,
        "proof_scope": "exact held stock recovery input custody",
        "boot_or_install_authority": False,
        "physical_controller_identity_verified": False,
        "device_contact": "none",
        "network_contact": "none",
    }
    if evidence.stock_hardware_variant is not None:
        receipt["stock_hardware_variant"] = evidence.stock_hardware_variant
    if profile.target == S19J_TARGET:
        receipt["stock_hashboard_topology"] = _s19j_stock_topology(stock_files)
    return receipt, members


def process_stock_boot_inputs(target, source, action, directory=None):
    """Verify an exact stock ZIP and handle ordinary recovery input files."""
    profile = _PROFILES.get(target)
    if profile is None:
        raise ValueError("Choose an exact supported BBCtrl stock recovery target")
    result = _produce(source, directory, action, profiles=(profile,), authenticate=_authenticate)
    result.pop("original_bmu_reauthenticated")
    return {**result, "original_stock_archive_reauthenticated": True}
