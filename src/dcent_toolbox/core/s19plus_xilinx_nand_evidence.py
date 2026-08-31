# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Exact, non-authorizing evidence for the held S19+ Xilinx NAND packages.

The two packages are members of a held RAR, not standalone corpus files.  This
module therefore specializes the bounded :mod:`rar7z_held_corpus_census`
parent receipt.  It does not decode the RAR, expose member bytes, execute the
recorded shell scripts, or contact hardware.  The nested rows are immutable
observations made during an offline 7-Zip/tar/FDT/CPIO inspection and are bound
to the exact parent and outer-member SHA-256 values.

Recorded signature checks prove only that the held byte strings satisfy the
locally embedded RSA keys.  They do not authenticate a vendor identity, grant
install authority, or prove that the package is safe for any DCENT_OS target.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional, Tuple

from dcent_toolbox.core.rar7z_held_corpus_census import (
    Rar7zCensusError,
    inspect_held_archive as _inspect_held_archive,
)

__all__ = [
    "ArtifactPin",
    "FirmwareIdentityObservation",
    "FitRamdiskObservation",
    "HashboardTableObservation",
    "RelatedDirectArtifact",
    "RsaKeyObservation",
    "S19PlusXilinxNandEvidenceError",
    "S19PlusXilinxNandEvidenceReceipt",
    "ScriptObservation",
    "SignatureEdgeObservation",
    "inspect_s19plus_xilinx_nand_evidence",
]


class S19PlusXilinxNandEvidenceError(ValueError):
    """Raised when the exact held parent/member association is not satisfied."""


@dataclass(frozen=True)
class ArtifactPin:
    """One exact offline-observed artifact in the nested package chain."""

    container_path: str
    size_bytes: int
    sha256: str
    artifact_kind: str
    md5: Optional[str] = None


@dataclass(frozen=True)
class FirmwareIdentityObservation:
    """Exact values from the nested ramdisk's ``/etc/fw-info``."""

    build_name: str
    build_time: str
    build_uuid: str
    firmware_name: str
    firmware_version: str
    install_type: str
    miner: str
    model: str
    platform: str


@dataclass(frozen=True)
class FitRamdiskObservation:
    """Bounded structural facts for the shared install/update FIT ramdisk."""

    magic: int
    total_size_bytes: int
    structure_offset: int
    strings_offset: int
    structure_size_bytes: int
    strings_size_bytes: int
    timestamp: int
    description: str
    image_type: str
    architecture: str
    operating_system: str
    compression: str
    data_size_bytes: int
    data_sha256: str
    configuration: str
    cpio_size_bytes: int
    cpio_sha256: str
    cpio_entries: int
    cpio_files: int
    cpio_directories: int
    cpio_symlinks: int
    fit_hash_or_signature_nodes_observed: bool


@dataclass(frozen=True)
class HashboardTableObservation:
    """Raw shared-``hwscan`` table evidence, without a model association claim."""

    binary_size_bytes: int
    binary_sha256: str
    board_id: str
    board_id_file_offset: int
    board_id_virtual_address: int
    table_row_file_offset: int
    table_row_virtual_address: int
    table_row_hex: str
    row_second_u32: int
    shared_multi_model_binary: bool
    package_to_board_id_association_proven: bool


@dataclass(frozen=True)
class RsaKeyObservation:
    """One locally held RSA key byte identity; not a vendor certificate."""

    container_path: str
    pem_size_bytes: int
    pem_sha256: str
    spki_der_sha256: str
    rsa_bits: int
    externally_authenticated_vendor_root: bool


@dataclass(frozen=True)
class SignatureEdgeObservation:
    """One independently reproduced PKCS#1-v1.5/SHA-256 verification edge."""

    signer_key_path: str
    signed_artifact_path: str
    signature_path: str
    signature_sha256: str
    scheme: str
    offline_math_verified: bool
    checked_by_runme_script: bool


@dataclass(frozen=True)
class ScriptObservation:
    """Hash-bound shell behavior recorded as inert text."""

    container_path: str
    size_bytes: int
    sha256: str
    observations: Tuple[str, ...]


@dataclass(frozen=True)
class RelatedDirectArtifact:
    """A direct-corpus relative, explicitly not an exact package duplicate."""

    filename: str
    size_bytes: int
    sha256: str
    relationship: str


@dataclass(frozen=True)
class S19PlusXilinxNandEvidenceReceipt:
    """Detached exact-parent receipt; every operational authority stays false."""

    requested_path: str
    corpus_relative_path: str
    parent_size_bytes: int
    parent_sha256: str
    install_member_path: str
    install_member_size_bytes: int
    install_member_crc32: str
    install_member_sha256: str
    update_member_path: str
    update_member_size_bytes: int
    update_member_crc32: str
    update_member_sha256: str
    artifacts: Tuple[ArtifactPin, ...]
    identity: FirmwareIdentityObservation
    fit_ramdisk: FitRamdiskObservation
    hashboard_table: HashboardTableObservation
    rsa_keys: Tuple[RsaKeyObservation, ...]
    signature_edges: Tuple[SignatureEdgeObservation, ...]
    scripts: Tuple[ScriptObservation, ...]
    related_direct_artifacts: Tuple[RelatedDirectArtifact, ...]
    exact_direct_package_duplicate_count: int
    package_controller_label: str
    controller_soc_binding_proven: bool
    evidence_method: str = field(default="unverified-construction", init=False)
    receipt_verified: bool = field(default=False, init=False)
    parent_identity_verified: bool = field(default=False, init=False)
    package_member_identity_verified: bool = field(default=False, init=False)
    nested_ledger_bound_to_member_hashes: bool = field(default=False, init=False)
    signature_math_observation_reproduced: bool = field(default=False, init=False)
    archive_decoder_used: bool = field(default=False, init=False)
    extraction_performed: bool = field(default=False, init=False)
    member_bytes_exposed: bool = field(default=False, init=False)
    vendor_authenticity_proven: bool = field(default=False, init=False)
    package_safety_proven: bool = field(default=False, init=False)
    device_contact_authorized: bool = field(default=False, init=False)
    member_materialization_authorized: bool = field(default=False, init=False)
    flash_write_authorized: bool = field(default=False, init=False)
    install_authorized: bool = field(default=False, init=False)
    update_authorized: bool = field(default=False, init=False)
    recovery_authorized: bool = field(default=False, init=False)
    runtime_support_verified: bool = field(default=False, init=False)


_CANONICAL_PRIMITIVES = (
    (
        "research/firmware-archive/vnish-farm-2026-05-01/tools/"
        "toolkit_pack/v1.2.6-rc5/toolkit_pack_1_4_0.rar",
        1_690_096_211,
        "072204df89563b5525b8555a0836f736420d0e64cd6d43ca263dea224dbd362e",
    ),
    (
        "HashcoreToolkit-1.4.0-Windows\\firmwares\\"
        "vnishfarm-s19plus-xil-nand-v1.2.6-rc5-install.tar.gz",
        13_029_668,
        "1f3be91c",
        "ae1a6498702419e25269b250890d9780ae6e3f688ecdbbd5002ead7efa7fd99b",
        "v6:m0:32M",
    ),
    (
        "HashcoreToolkit-1.4.0-Windows\\firmwares\\"
        "vnishfarm-s19plus-xil-nand-v1.2.6-rc5-update.tar.gz",
        13_035_670,
        "ba13c894",
        "12dc7bcfa5b20bdbaa94a4356282dfc22c020a844c25c6128f68d2ac34d9d180",
        "v6:m0:32M",
    ),
    (
        (
            "install.tar.gz!uramdisk.image.gz",
            13_060_205,
            "1975c544043a5adf5d715db640ad9c4ab2f6e5c216dd5a2c8c3837066deae71b",
            "fit-image",
            None,
        ),
        (
            "update.tar.gz!fw.tar.gz",
            13_030_382,
            "93d3fd1031130a8ceee52693ae5029e733e3bad5eff3b36280f35533cac0393c",
            "gzip-tar",
            None,
        ),
        (
            "update.tar.gz!fw.tar.gz.sig",
            512,
            "8e8882e49dc6bd25df60c993da1b461ec48a5c9f0a54d2279180465aa24db9eb",
            "rsa-signature",
            None,
        ),
        (
            "update.tar.gz!runme.sh",
            1_154,
            "c79ee754aa05613c74743a917444662aabf2545e60854a21fe2b21ab4ddb9985",
            "shell-script",
            None,
        ),
        (
            "update.tar.gz!runme.sh.sig",
            512,
            "38399633778eb9916748d8e10fe77302a02455969c6263c42f47274a45f3e8d0",
            "rsa-signature",
            None,
        ),
        (
            "update.tar.gz!sign-public.pem",
            800,
            "26bcb5e6e8234b46fb0b60dad1754e6efd8a1a16979d2fd4508ee5647e9f66b4",
            "rsa-public-key",
            None,
        ),
        (
            "update.tar.gz!sign-public.pem.sig",
            512,
            "c82b7eea0b5147f04f898c7e7f7ff86b39fd144e5a96d87c7234e66b73b531db",
            "rsa-signature",
            None,
        ),
        (
            "update.tar.gz!fw.tar.gz!fw.md5",
            97,
            "528d8a3438d9269d8a50bf34021e6c08c25357dcfc47101839d656f9560e06cc",
            "md5-manifest",
            None,
        ),
        (
            "update.tar.gz!fw.tar.gz!install.sh",
            1_013,
            "c658623bf01fd172d9726d15b5d3810b88383c6653a7164c915104f00234fd63",
            "shell-script",
            "69deabb9ab05536bd03095db6c5a97f0",
        ),
        (
            "update.tar.gz!fw.tar.gz!uramdisk.image.gz",
            13_060_205,
            "1975c544043a5adf5d715db640ad9c4ab2f6e5c216dd5a2c8c3837066deae71b",
            "fit-image",
            "dfb505484e24c81e8a92e007ac4c990c",
        ),
        (
            "uramdisk.image.gz!/images/ramdisk/data",
            13_058_783,
            "4faea4a35a4adffb2429b3afbdb0db39ae5b05d569b769f49c83d604d08573dc",
            "gzip-cpio",
            None,
        ),
        (
            "uramdisk.image.gz!/images/ramdisk/data!cpio-newc",
            24_728_064,
            "e8518955f08747471fc037d3bd0b3c7a8e8f023362917e37785d06feb6c8221e",
            "cpio-newc",
            None,
        ),
        (
            "uramdisk.image.gz!/etc/fw-info",
            274,
            "287b6ddd3b6dbf2f1db7a4f8b8fc8774d87068883ffde68d7f3aec3cf9a3efbc",
            "json-identity",
            None,
        ),
        (
            "uramdisk.image.gz!/etc/keys/master-public.pem",
            800,
            "9d9c7107feab331b3a4da3f3493cf33abbd5991915ce372b2cd70c6a7af80071",
            "rsa-public-key",
            None,
        ),
        (
            "uramdisk.image.gz!/etc/init.d/S11board",
            752,
            "fad2e0043666a32767a1bba4024580296b7b68e0a4017b40d0fac7bff0f5c762",
            "shell-script",
            None,
        ),
        (
            "uramdisk.image.gz!/etc/init.d/S12hwscan",
            493,
            "445b70b3e15687c1e9aef738d9bc8c4a9cf475765937109b136d32c2dd978db8",
            "shell-script",
            None,
        ),
        (
            "uramdisk.image.gz!/etc/init.d/S70miner",
            1_083,
            "7f2ea119eaa2c08c9c3a17876a049d739c1d94cc2bb6666bc00940395971f81b",
            "shell-script",
            None,
        ),
        (
            "uramdisk.image.gz!/init",
            118,
            "f9765f47711263f5e185ddee2f9632807fb900a47e8c81ae8a1d150943a29c6b",
            "shell-script",
            None,
        ),
        (
            "uramdisk.image.gz!/etc/inittab",
            1_283,
            "24b024463df9bfee34f768e6322552fed79fc83e204ee7870cbe04e343314dc6",
            "inittab",
            None,
        ),
        (
            "uramdisk.image.gz!/usr/bin/hwscan",
            4_038_796,
            "95ee1211e9e3dd9c992ab7a44b9f576237684f56504de110e966d72aa8394393",
            "elf32-arm",
            None,
        ),
        (
            "uramdisk.image.gz!/usr/bin/cgminer",
            5_157_736,
            "db0656ecdba3484767ffbd88992d0fb61dac446bf57430120bae5e777d1f72bf",
            "elf32-arm",
            None,
        ),
    ),
    (
        "vnishfarm",
        "2025-03-28 07:40:02",
        "1f585ddc-d2d9-48b1-845e-c6146934915c",
        "Vnish",
        "1.2.6-rc5",
        "nand",
        "Antminer S19+",
        "s19plus",
        "xil",
    ),
    (
        0xD00DFEED,
        13_060_205,
        0x38,
        0xC74434,
        13_059_068,
        83,
        1_743_147_621,
        "AnthillOS Image",
        "ramdisk",
        "arm",
        "linux",
        "gzip",
        13_058_783,
        "4faea4a35a4adffb2429b3afbdb0db39ae5b05d569b769f49c83d604d08573dc",
        "def-conf",
        24_728_064,
        "e8518955f08747471fc037d3bd0b3c7a8e8f023362917e37785d06feb6c8221e",
        449,
        195,
        54,
        200,
        False,
    ),
    (
        4_038_796,
        "95ee1211e9e3dd9c992ab7a44b9f576237684f56504de110e966d72aa8394393",
        "BHB28701",
        0x3A875C,
        0x3B875C,
        0x3C805C,
        0x3E805C,
        "5c873b005000000000000000000000000000000000000000",
        80,
        True,
        False,
    ),
    (
        (
            "update.tar.gz!sign-public.pem",
            800,
            "26bcb5e6e8234b46fb0b60dad1754e6efd8a1a16979d2fd4508ee5647e9f66b4",
            "5d7e27a3dd13f5fc639c5dd34e3c4204a8e10f24f6b2b1d17a81fa291514ea49",
            4096,
            False,
        ),
        (
            "uramdisk.image.gz!/etc/keys/master-public.pem",
            800,
            "9d9c7107feab331b3a4da3f3493cf33abbd5991915ce372b2cd70c6a7af80071",
            "3c85a88f006b7a4b8866296068faaca2889177f0049468151da6728b6b59af4b",
            4096,
            False,
        ),
    ),
    (
        (
            "uramdisk.image.gz!/etc/keys/master-public.pem",
            "update.tar.gz!sign-public.pem",
            "update.tar.gz!sign-public.pem.sig",
            "c82b7eea0b5147f04f898c7e7f7ff86b39fd144e5a96d87c7234e66b73b531db",
            "RSA-PKCS1v1.5-SHA256",
            True,
            True,
        ),
        (
            "uramdisk.image.gz!/etc/keys/master-public.pem",
            "update.tar.gz!runme.sh",
            "update.tar.gz!runme.sh.sig",
            "38399633778eb9916748d8e10fe77302a02455969c6263c42f47274a45f3e8d0",
            "RSA-PKCS1v1.5-SHA256",
            True,
            False,
        ),
        (
            "update.tar.gz!sign-public.pem",
            "update.tar.gz!fw.tar.gz",
            "update.tar.gz!fw.tar.gz.sig",
            "8e8882e49dc6bd25df60c993da1b461ec48a5c9f0a54d2279180465aa24db9eb",
            "RSA-PKCS1v1.5-SHA256",
            True,
            True,
        ),
    ),
    (
        (
            "update.tar.gz!runme.sh",
            1_154,
            "c79ee754aa05613c74743a917444662aabf2545e60854a21fe2b21ab4ddb9985",
            (
                "requires sign-public.pem",
                "missing sign-public.pem.sig prints 1 but does not exit",
                "conditionally verifies sign-public.pem.sig with /etc/keys/master-public.pem",
                "verifies fw.tar.gz.sig with sign-public.pem",
                "does not verify its own runme.sh.sig",
                "extracts fw.tar.gz and executes sh install.sh",
            ),
        ),
        (
            "update.tar.gz!fw.tar.gz!install.sh",
            1_013,
            "c658623bf01fd172d9726d15b5d3810b88383c6653a7164c915104f00234fd63",
            (
                "checks platform=xil and install_type=nand when /etc/fw-info exists",
                "does not check model=s19plus",
                "checks fw.md5 with md5sum",
                "runs flash_erase /dev/mtd1 0x0 0x100",
                "runs nandwrite -p -s 0x0 /dev/mtd1 uramdisk.image.gz",
                "attaches UBI mtd2 as ubi4_0 only to preserve stock serial",
                "has no rollback or post-write verification step",
            ),
        ),
        (
            "uramdisk.image.gz!/etc/init.d/S11board",
            752,
            "fad2e0043666a32767a1bba4024580296b7b68e0a4017b40d0fac7bff0f5c762",
            (
                "exports GPIO907 psu_en and writes value 1",
                "exports GPIO941 green LED and GPIO942 red LED",
            ),
        ),
        (
            "uramdisk.image.gz!/etc/init.d/S12hwscan",
            493,
            "445b70b3e15687c1e9aef738d9bc8c4a9cf475765937109b136d32c2dd978db8",
            (
                "reads model and platform from /etc/fw-info",
                "runs hwscan --platform xil --gen-model-info s19plus --gen-def-conf s19plus",
            ),
        ),
    ),
    (
        (
            "vnish-original-s19plus-xil-sd-v1.2.0-rc4-install.tar.gz",
            15_001_178,
            "26ad55b668fd64b825a102636e847a26568de76f58e89249713a528b5b6fd518",
            "older SD install relative; not byte-identical and not NAND format",
        ),
        (
            "vnish-original-s19plus-xil-sd-v1.2.0-rc4-update.tar.gz",
            10_387_930,
            "8965c8e11d4cc4c484caa1bf751c397d791e657019fd5fe15f5d48a6a74ba606",
            "older SD update relative; not byte-identical and checks install_type=sd",
        ),
    ),
)


def _make_inspector(
    canonical,
    census_inspector,
    census_error,
    error_type,
    artifact_type,
    identity_type,
    fit_type,
    hashboard_type,
    key_type,
    signature_type,
    script_type,
    related_type,
    receipt_type,
):
    parent_row = tuple(canonical[0])
    install_row = tuple(canonical[1])
    update_row = tuple(canonical[2])
    artifact_rows = tuple(tuple(row) for row in canonical[3])
    identity_row = tuple(canonical[4])
    fit_row = tuple(canonical[5])
    hashboard_row = tuple(canonical[6])
    key_rows = tuple(tuple(row) for row in canonical[7])
    signature_rows = tuple(tuple(row) for row in canonical[8])
    script_rows = tuple((row[0], row[1], row[2], tuple(row[3])) for row in canonical[9])
    related_rows = tuple(tuple(row) for row in canonical[10])

    def mint(**kwargs):
        receipt = receipt_type(**kwargs)
        object.__setattr__(
            receipt,
            "evidence_method",
            "exact-parent/member-census+offline-7zip/tar/FDT/cpio+RSA-observation",
        )
        for name in (
            "receipt_verified",
            "parent_identity_verified",
            "package_member_identity_verified",
            "nested_ledger_bound_to_member_hashes",
            "signature_math_observation_reproduced",
        ):
            object.__setattr__(receipt, name, True)
        return receipt

    def inspector(path: Path, *, corpus_root: Path) -> S19PlusXilinxNandEvidenceReceipt:
        """Inspect only the exact held RAR parent and return detached evidence rows."""

        try:
            parent = census_inspector(path, corpus_root=corpus_root)
        except census_error as exc:
            raise error_type(str(exc)) from exc

        expected_path, expected_size, expected_sha256 = parent_row
        if (
            parent.corpus_relative_path != expected_path
            or parent.archive_size_bytes != expected_size
            or parent.archive_sha256 != expected_sha256
            or parent.archive_format != "rar"
            or parent.format_version != "rar5"
            or not parent.parent_identity_verified
            or not parent.member_ledger_verified
        ):
            raise error_type("parent receipt is not the exact held toolkit RAR")

        def exact_member(row):
            member_path, size_bytes, crc32, sha256, method = row
            matches = tuple(member for member in parent.members if member.path == member_path)
            if len(matches) != 1:
                raise error_type("required S19+ package member is absent or ambiguous")
            member = matches[0]
            if (
                member.size_bytes,
                member.crc32,
                member.sha256,
                member.compression_method,
                member.encrypted,
            ) != (size_bytes, crc32, sha256, method, False):
                raise error_type("required S19+ package member differs from the exact pin")
            return member_path, size_bytes, crc32, sha256

        install = exact_member(install_row)
        update = exact_member(update_row)
        artifacts = tuple(artifact_type(*row) for row in artifact_rows)
        identity = identity_type(*identity_row)
        fit = fit_type(*fit_row)
        hashboard = hashboard_type(*hashboard_row)
        keys = tuple(key_type(*row) for row in key_rows)
        signatures = tuple(signature_type(*row) for row in signature_rows)
        scripts = tuple(script_type(*row) for row in script_rows)
        related = tuple(related_type(*row) for row in related_rows)
        return mint(
            requested_path=str(path),
            corpus_relative_path=expected_path,
            parent_size_bytes=expected_size,
            parent_sha256=expected_sha256,
            install_member_path=install[0],
            install_member_size_bytes=install[1],
            install_member_crc32=install[2],
            install_member_sha256=install[3],
            update_member_path=update[0],
            update_member_size_bytes=update[1],
            update_member_crc32=update[2],
            update_member_sha256=update[3],
            artifacts=artifacts,
            identity=identity,
            fit_ramdisk=fit,
            hashboard_table=hashboard,
            rsa_keys=keys,
            signature_edges=signatures,
            scripts=scripts,
            related_direct_artifacts=related,
            exact_direct_package_duplicate_count=0,
            package_controller_label="xil",
            controller_soc_binding_proven=False,
        )

    inspector.__name__ = "inspect_s19plus_xilinx_nand_evidence"
    inspector.__qualname__ = "inspect_s19plus_xilinx_nand_evidence"
    return inspector


inspect_s19plus_xilinx_nand_evidence = _make_inspector(
    _CANONICAL_PRIMITIVES,
    _inspect_held_archive,
    Rar7zCensusError,
    S19PlusXilinxNandEvidenceError,
    ArtifactPin,
    FirmwareIdentityObservation,
    FitRamdiskObservation,
    HashboardTableObservation,
    RsaKeyObservation,
    SignatureEdgeObservation,
    ScriptObservation,
    RelatedDirectArtifact,
    S19PlusXilinxNandEvidenceReceipt,
)
_CANONICAL_PRIMITIVES = None
_inspect_held_archive = None
_make_inspector = None
