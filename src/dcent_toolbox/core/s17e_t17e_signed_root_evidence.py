# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Fail-closed, read-only evidence profiles for exact signed S17e/T17e roots.

The canonical signed-tar verifier admits the two exact outer archives, their
nested payloads, and their payload-contained (therefore circular) trust roots.
This module then attaches byte-derived control-board observations to those
exact archive identities.  It does not extract to the filesystem, contact a
device or network, select a writer, or grant BoardDesc/install/runtime authority.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
from pathlib import Path
import sys
from typing import Any, Dict, Mapping, Optional, Sequence, Tuple, Union

from dcent_toolbox.core.held_bitmain_signed_tar_corpus_manifest import (
    HeldBitmainSignedTarManifestError,
    SignedTarProfile,
    inspect_signed_tar,
)

__all__ = [
    "S17eT17eSignedRootEvidenceError",
    "S17E_T17E_PROFILES",
    "build_s17e_t17e_signed_root_evidence",
    "render_s17e_t17e_signed_root_evidence",
]

SCHEMA_VERSION = 1
REJECTED_MISFILED_CGMINER_SHA256 = (
    "9283110862c74a7546923915be3a3d639768b56bf769577a47908df704887b8b"
)
SIGNED_CGMINER_SHA256 = "68df4a7e393f467a645a4e50a3cf79fa1cf2a04b5c7f00c0576dc564a9199276"


class S17eT17eSignedRootEvidenceError(ValueError):
    """An exact signed-root profile or its fail-closed state did not match."""


@dataclass(frozen=True)
class SignedRootProfile:
    profile_id: str
    archive_filename: str
    model_claim: str
    board_target: str
    outer_size_bytes: int
    outer_sha256: str
    nested_size_bytes: int
    nested_sha256: str
    ramdisk_size_bytes: int
    ramdisk_sha256: str
    expanded_rootfs_sha256: str
    bmminer_size_bytes: int
    bmminer_sha256: str
    jig_size_bytes: int
    jig_md5: str
    hashboard_code: str
    config_asic_num_observation: int


S17E_T17E_PROFILES: Tuple[SignedRootProfile, ...] = (
    SignedRootProfile(
        profile_id="held-s17e-signed-root",
        archive_filename="Antminer-S17e-user-OM-202004221119-sig_5818.tar.gz",
        model_claim="Antminer S17e",
        board_target="am2-s17e",
        outer_size_bytes=17_655_112,
        outer_sha256="e8a42d0297557ab0c6e8a1035fa6d0b5134ce4266abe0e02e2bf5a215e55591f",
        nested_size_bytes=17_660_728,
        nested_sha256="4c9ff8ca5ad2ebe1f27d9935ff612d9d7f90f5f5e82a9524ca77af675a6f98d2",
        ramdisk_size_bytes=13_389_981,
        ramdisk_sha256="ae6556734f1de9a7e1c091555736c75f9b9bce8ba8148ebb3d6a158c295f4089",
        expanded_rootfs_sha256=("094e03d98835accdc16e01c5b3eb679e58864d2a64ef1131372b2b71c5f24033"),
        bmminer_size_bytes=869_519,
        bmminer_sha256="819bd5ee790f3ce74f61a45546856e0cd7b37a62e7ec2263ebb83e35220c8243",
        jig_size_bytes=798_271,
        jig_md5="5324d7ec1701743c88afaf8533766a29",
        hashboard_code="BHB16601",
        config_asic_num_observation=135,
    ),
    SignedRootProfile(
        profile_id="held-t17e-signed-root",
        archive_filename="Antminer-T17e-user-OM-202004221121-sig_5820.tar.gz",
        model_claim="Antminer T17e",
        board_target="am2-t17e",
        outer_size_bytes=17_646_324,
        outer_sha256="994f9d1e929af94b5affdf340ad53ccb7ebeab007e3fc3ab0ae5902a1b5f9cf7",
        nested_size_bytes=17_651_715,
        nested_sha256="1e2fdab1c7e4014f6c44b6e57aa9a2df977da41292561a91904c4927a8ef79f2",
        ramdisk_size_bytes=13_384_768,
        ramdisk_sha256="399aa8534a74ba8cf78f74e95dac4162915b47e06d8fa7c974c284169dbb8024",
        expanded_rootfs_sha256=("7f92c7741edda5c492840c5aabf9bec9974e1cf4d1e7792049ef794e1c57165c"),
        bmminer_size_bytes=873_951,
        bmminer_sha256="d0f14d843e35b15ffdf73d3523fa637ac318ade6c1a660764ceab5a48e135ffe",
        jig_size_bytes=804_391,
        jig_md5="b11a5c03935207343859f66dbba42f26",
        hashboard_code="BHB16701",
        config_asic_num_observation=78,
    ),
)

_SHARED_NESTED_PINS: Mapping[str, Tuple[int, str]] = {
    "BOOT.bin": (
        2_735_664,
        "8ddf0498b19949fcf52cb186c5e31dfb27c06e410817c9193424a44604736648",
    ),
    "devicetree.dtb": (
        7_650,
        "10a0199be8a638c4bf319a623362a89b6bee38f732ab00204df499a2f25ad2ea",
    ),
    "runme.sh": (
        1_571,
        "755088b87278c328798b9180266ae1128dece8ca863cd621c1dc5fedaa010c59",
    ),
    "uImage": (
        4_006_832,
        "85f7da5f8205a684acb057ce7268d2e395bc4f39e5ae4c088bbf4ede1fcb638f",
    ),
}


def _require(
    condition: bool,
    detail: str,
    _error_type: type[S17eT17eSignedRootEvidenceError] = S17eT17eSignedRootEvidenceError,
) -> None:
    if not condition:
        raise _error_type(detail)


def _member_map(
    artifact: Mapping[str, Any],
    _str: type[str] = str,
) -> Dict[str, Mapping[str, Any]]:
    return {_str(item["path"]): item for item in artifact["nested"]["members"]}


def _validated_model_record(
    profile: SignedRootProfile,
    artifact: Mapping[str, Any],
    _require_fn: Any = _require,
    _member_map_fn: Any = _member_map,
    _shared_pins: Tuple[Tuple[str, int, str], ...] = tuple(
        (name, pin[0], pin[1]) for name, pin in _SHARED_NESTED_PINS.items()
    ),
) -> Dict[str, Any]:
    context = profile.archive_filename
    require = _require_fn
    require(artifact.get("path") == context, f"{context}: canonical path drift")
    require(
        artifact.get("identity_provenance", {}).get("model_claim") == profile.model_claim,
        f"{context}: filename model claim drift",
    )
    require(
        artifact.get("identity_provenance", {}).get("hardware_identity_authorized") is False,
        f"{context}: canonical analyzer granted hardware identity",
    )
    outer = artifact.get("outer", {})
    nested = artifact.get("nested", {})
    require(outer.get("size_bytes") == profile.outer_size_bytes, f"{context}: outer size drift")
    require(outer.get("sha256") == profile.outer_sha256, f"{context}: outer SHA-256 drift")
    require(
        nested.get("size_bytes") == profile.nested_size_bytes,
        f"{context}: nested size drift",
    )
    require(
        nested.get("sha256") == profile.nested_sha256,
        f"{context}: nested SHA-256 drift",
    )
    integrity = artifact.get("integrity", {})
    for key in ("exact_profile", "outer_structure", "nested_structure", "payload_signature"):
        require(integrity.get(key) == "verified", f"{context}: {key} is not verified")
    signature = artifact.get("signature", {})
    require(
        signature.get("payload_signature_state") == "verified",
        f"{context}: payload signature is not verified",
    )
    require(
        signature.get("signer_chain_state") == "self-consistent-payload-contained-root",
        f"{context}: unexpected signer-chain scope",
    )
    require(
        signature.get("production_trust_authorized") is False,
        f"{context}: circular root must not authorize production trust",
    )
    proof_scope = artifact.get("proof_scope", {})
    for key in (
        "boarddesc_authority",
        "filesystem_mutation",
        "install_authority",
        "output_file_writer_provided",
        "payload_substitution_authority",
        "recovery_authority",
        "writer_semantics_authority",
    ):
        require(proof_scope.get(key) is False, f"{context}: canonical {key} escaped")

    members = _member_map_fn(artifact)
    for member_name, size_bytes, sha256 in _shared_pins:
        member = members.get(member_name, {})
        require(
            member.get("size_bytes") == size_bytes and member.get("sha256") == sha256,
            f"{context}: shared {member_name} pin drift",
        )
    ramdisk = members.get("uramdisk.image.gz", {})
    require(
        ramdisk.get("size_bytes") == profile.ramdisk_size_bytes
        and ramdisk.get("sha256") == profile.ramdisk_sha256,
        f"{context}: ramdisk pin drift",
    )

    return {
        "profile_id": profile.profile_id,
        "board_target_label": {
            "value": profile.board_target,
            "provenance": "exact-profile model mapping for offline evidence only",
            "runtime_identity_authorized": False,
        },
        "archive": {
            "filename": profile.archive_filename,
            "outer_size_bytes": profile.outer_size_bytes,
            "outer_sha256": profile.outer_sha256,
            "nested_size_bytes": profile.nested_size_bytes,
            "nested_sha256": profile.nested_sha256,
            "payload_signature_state": "verified",
            "root_chain_scope": "circular-self-consistency-only; no separate root evidence",
            "production_trust_authorized": False,
        },
        "rootfs": {
            "u_boot_ramdisk_size_bytes": profile.ramdisk_size_bytes,
            "u_boot_ramdisk_sha256": profile.ramdisk_sha256,
            "expanded_ext2_size_bytes": 104_857_600,
            "expanded_ext2_sha256": profile.expanded_rootfs_sha256,
            "binding": "offline-derived observation transitively bound to exact signed archive",
            "filesystem_extraction_provided": False,
        },
        "model_specific_observations": {
            "bmminer": {
                "size_bytes": profile.bmminer_size_bytes,
                "sha256": profile.bmminer_sha256,
                "hardware_device_strings": ["/dev/axi_fpga_dev", "/dev/fpga_mem"],
            },
            "single_board_test": {
                "size_bytes": profile.jig_size_bytes,
                "md5": profile.jig_md5,
            },
            "hashboard_code": profile.hashboard_code,
            "vendor_config_asic_type": {
                "value": "0x1396",
                "meaning": "factory Config.ini/build contract; not silicon readback",
            },
            "vendor_config_asic_num": {
                "value": profile.config_asic_num_observation,
                "meaning": "observed factory-config comparison only; geometry not authorized",
            },
        },
    }


def _build_s17e_t17e_signed_root_evidence(
    s17e_archive: Union[str, Path],
    t17e_archive: Union[str, Path],
    *,
    profiles: Tuple[SignedRootProfile, ...],
    held_profiles: Tuple[Tuple[str, SignedTarProfile], ...],
    shared_pins: Tuple[Tuple[str, int, str], ...],
    path_type: Any,
    require_fn: Any,
    inspect_fn: Any,
    inspector_error: Any,
    validate_fn: Any,
    zip_fn: Any,
    tuple_fn: Any,
    sorted_fn: Any,
    error_type: Any,
    schema_version: int,
    rejected_cgminer_sha256: str,
    signed_cgminer_sha256: str,
) -> Dict[str, Any]:
    """Validate the exact two signed archives and return bounded observations."""

    paths = (path_type(s17e_archive), path_type(t17e_archive))
    require_fn(paths[0] != paths[1], "S17e and T17e archive paths must be distinct")
    expected_names = tuple_fn(profile.archive_filename for profile in profiles)
    require_fn(
        tuple_fn(path.name for path in paths) == expected_names,
        "archive arguments must be exact S17e then exact T17e profile filenames",
    )
    records = []
    held_profile_map = {name: profile for name, profile in held_profiles}
    for path, profile in zip_fn(paths, profiles):
        canonical_profile = held_profile_map.get(profile.archive_filename)
        require_fn(
            canonical_profile is not None,
            f"missing canonical profile for {profile.archive_filename}",
        )
        try:
            artifact = inspect_fn(path, canonical_profile)
        except inspector_error as exc:
            raise error_type(
                f"{profile.archive_filename}: canonical signed-tar verification failed: {exc}"
            ) from exc
        records.append(validate_fn(profile, artifact))

    require_fn(
        rejected_cgminer_sha256 != signed_cgminer_sha256,
        "rejected and signed cgminer pins collided",
    )
    return {
        "schema_version": schema_version,
        "kind": "s17e_t17e_exact_signed_root_read_only_evidence",
        "models": records,
        "shared_signed_boot": {
            name: {"size_bytes": pin[0], "sha256": pin[1]} for name, *pin in sorted_fn(shared_pins)
        },
        "shared_control_board_observations": {
            "soc": "xlnx,zynq-7000",
            "declared_memory_bytes": 268_435_456,
            "serial_alias": "/amba@0/serial@e0000000",
            "chosen_stdout": "/amba@0/serial@e0001000",
            "boot_console": "ttyPS0,115200",
            "nand_partitions": [
                {"label": "BOOT.bin-env-dts-kernel", "offset": "0x00000000", "size": "0x02800000"},
                {"label": "ramfs", "offset": "0x02800000", "size": "0x02000000"},
                {"label": "configs", "offset": "0x04800000", "size": "0x00800000"},
                {"label": "reserve", "offset": "0x05000000", "size": "0x01000000"},
                {"label": "ramfs-bak", "offset": "0x06000000", "size": "0x02000000"},
                {"label": "reserve1", "offset": "0x08000000", "size": "0x08000000"},
            ],
            "device_tree_omissions": [
                "programmable-logic UART mapping",
                "FPGA/UIO register map",
                "hashboard reset/plug-detect/enable GPIO mapping",
                "fan controller mapping",
            ],
            "userspace_split": {
                "cgminer": {
                    "size_bytes": 283_195,
                    "sha256": signed_cgminer_sha256,
                    "role_evidence": "libcmd_trans_a.so.0 command/API client",
                },
                "bmminer": "model-specific hardware process using libcmd_trans_b.so.0",
                "ipc_libraries": {
                    "usr/bin/libcmd_trans_a.so": "a9e7fe87eb00f3bad95918cf6e63ca6acf20ac5edfc21a4f031ea733b626fd8b",
                    "usr/bin/libcmd_trans_b.so": "5ae748dfbbd57e02e9a3a1cf8b1d051cc2c01bcb93d6ab2e2604578d0864818c",
                },
                "kernel_modules": {
                    "lib/modules/bitmain_axi.ko": "00500755f72420e3c084e0ea6ecfe71b7989a219a972c2db5e34818f3f750ab4",
                    "lib/modules/fpga_mem_driver.ko": "2ec39eda2d5b691c07475b73797c335949a56eb6df9b0a5d83881474bfff0c3f",
                },
            },
        },
        "rejected_provenance": {
            "sha256": rejected_cgminer_sha256,
            "size_bytes": 1_481_552,
            "reason": (
                "not present in either exact signed root; byte-identical misfiled "
                "S17e/T17/T17e corpus copy is BM1391/S11-era evidence"
            ),
            "s17e_t17e_wire_authority": False,
        },
        "unresolved_runtime_datums": [
            "live silicon ChipID / exact wire codec",
            "chain count and chips per chain",
            "FPGA register and FIFO layout",
            "chain UART mapping and baud plan",
            "hashboard reset / plug-detect / enable GPIO mapping",
            "PIC command framing and exact per-chain addresses",
            "safe voltage envelope and conversion law",
            "fan PWM/tach mapping and thermal shutdown thresholds",
            "install-slot selection, revert, and rollback semantics",
        ],
        "disposition": {
            "lifecycle": "package_only_denied",
            "host_read_only_evidence_usable": True,
            "management_composition_authorized": False,
            "transport_composition_authorized": False,
            "stock_first_install_authorized": False,
            "toolbox_route_authorized": False,
        },
        "proof_scope": {
            "classification": "offline-held-artifact-evidence-only",
            "boarddesc_authority": False,
            "device_contact": "none",
            "filesystem_mutation": False,
            "install_authority": False,
            "network_contact": "none",
            "output_file_writer_provided": False,
            "recovery_authority": False,
            "runtime_dispatch_authority": False,
            "transport_authority": False,
            "writer_semantics_authority": False,
        },
    }


def _make_public_builder() -> Any:
    impl = _build_s17e_t17e_signed_root_evidence
    path_type = Path
    require_fn = _require
    inspect_fn = inspect_signed_tar
    inspector_error = HeldBitmainSignedTarManifestError
    validate_fn = _validated_model_record
    zip_fn = zip
    tuple_fn = tuple
    sorted_fn = sorted
    error_type = S17eT17eSignedRootEvidenceError
    rejected_sha = REJECTED_MISFILED_CGMINER_SHA256
    signed_sha = SIGNED_CGMINER_SHA256
    schema_version = SCHEMA_VERSION
    shared_pins = tuple((name, pin[0], pin[1]) for name, pin in _SHARED_NESTED_PINS.items())
    profiles = tuple(
        SignedRootProfile(
            profile.profile_id,
            profile.archive_filename,
            profile.model_claim,
            profile.board_target,
            profile.outer_size_bytes,
            profile.outer_sha256,
            profile.nested_size_bytes,
            profile.nested_sha256,
            profile.ramdisk_size_bytes,
            profile.ramdisk_sha256,
            profile.expanded_rootfs_sha256,
            profile.bmminer_size_bytes,
            profile.bmminer_sha256,
            profile.jig_size_bytes,
            profile.jig_md5,
            profile.hashboard_code,
            profile.config_asic_num_observation,
        )
        for profile in S17E_T17E_PROFILES
    )
    outer_members = (
        "cert.pem",
        "cert.pem.sig",
        "fw.tar.gz",
        "fw.tar.gz.sig",
        "runme.sh",
        "runme.sh.sig",
        "version_number",
    )
    nested_members = (
        "BOOT.bin",
        "devicetree.dtb",
        "md5_info",
        "runme.sh",
        "uImage",
        "uramdisk.image.gz",
        "version",
    )
    held_profiles = (
        (
            profiles[0].archive_filename,
            SignedTarProfile(
                profiles[0].archive_filename,
                profiles[0].model_claim,
                "202004221119",
                "sig_5818",
                profiles[0].outer_size_bytes,
                profiles[0].outer_sha256,
                profiles[0].nested_size_bytes,
                profiles[0].nested_sha256,
                "2.17997.64",
                "5818",
                outer_members,
                nested_members,
                None,
            ),
        ),
        (
            profiles[1].archive_filename,
            SignedTarProfile(
                profiles[1].archive_filename,
                profiles[1].model_claim,
                "202004221121",
                "sig_5820",
                profiles[1].outer_size_bytes,
                profiles[1].outer_sha256,
                profiles[1].nested_size_bytes,
                profiles[1].nested_sha256,
                "2.18097.82",
                "5820",
                outer_members,
                nested_members,
                None,
            ),
        ),
    )

    def build(
        s17e_archive: Union[str, Path],
        t17e_archive: Union[str, Path],
    ) -> Dict[str, Any]:
        return impl(
            s17e_archive,
            t17e_archive,
            profiles=profiles,
            held_profiles=held_profiles,
            shared_pins=shared_pins,
            path_type=path_type,
            require_fn=require_fn,
            inspect_fn=inspect_fn,
            inspector_error=inspector_error,
            validate_fn=validate_fn,
            zip_fn=zip_fn,
            tuple_fn=tuple_fn,
            sorted_fn=sorted_fn,
            error_type=error_type,
            schema_version=schema_version,
            rejected_cgminer_sha256=rejected_sha,
            signed_cgminer_sha256=signed_sha,
        )

    return build


build_s17e_t17e_signed_root_evidence = _make_public_builder()
del _make_public_builder


def _make_public_renderer(builder: Any) -> Any:
    dumps = json.dumps

    def render(
        s17e_archive: Union[str, Path],
        t17e_archive: Union[str, Path],
    ) -> str:
        evidence = builder(s17e_archive, t17e_archive)
        return dumps(evidence, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n"

    return render


render_s17e_t17e_signed_root_evidence = _make_public_renderer(build_s17e_t17e_signed_root_evidence)
del _make_public_renderer


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Emit read-only evidence for exact held signed S17e/T17e roots."
    )
    parser.add_argument("s17e_archive", type=Path)
    parser.add_argument("t17e_archive", type=Path)
    args = parser.parse_args(argv)
    try:
        sys.stdout.write(
            render_s17e_t17e_signed_root_evidence(args.s17e_archive, args.t17e_archive)
        )
    except S17eT17eSignedRootEvidenceError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
