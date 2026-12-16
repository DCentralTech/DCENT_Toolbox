# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Exact, host-only analysis of six held X17 recovery archives.

The outer held-media census intentionally stops at archive metadata.  This
module goes one bounded level deeper for the stock-labelled S17 and T17
archives plus S17+, T17+, S17e, and T17e.  It pins every regular member,
validates the legacy U-Boot and Zynq headers, verifies the signatures in the
four signed capsules with their embedded public key, and records the
destructive vendor writer semantics as evidence.

It can also materialize the exact *host files* under ``output/media``.  That is
an evidence/artifact operation only: it never writes removable media, contacts
a miner, executes vendor shell, authorizes boot, or substitutes DCENT_OS.
"""

from __future__ import annotations

import binascii
import builtins
from dataclasses import dataclass
import gzip
import hashlib
import io
import os
from pathlib import Path, PurePosixPath
import stat
import struct
import tarfile
from types import FunctionType, SimpleNamespace
from typing import Final, Optional
import weakref
import zipfile

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa


MAX_ARCHIVE_BYTES: Final = 64 * 1024 * 1024
MAX_ARCHIVE_MEMBERS: Final = 32
MAX_MEMBER_BYTES: Final = 80 * 1024 * 1024
MAX_DECLARED_BYTES: Final = 128 * 1024 * 1024
MAX_NESTED_MEMBERS: Final = 16
MAX_RAMDISK_BYTES: Final = 80 * 1024 * 1024
MANIFEST_SCHEMA: Final = "dcent.am2-x17-host-artifact.v1"


class Am2X17InnerMediaError(ValueError):
    """Raised when exact X17 evidence is absent, ambiguous, or unsafe."""


@dataclass(frozen=True)
class X17MemberPin:
    path: str
    size_bytes: int
    sha256: str
    role: str


@dataclass(frozen=True)
class X17ProofFacet:
    name: str
    state: str
    evidence: str


@dataclass(frozen=True)
class X17StorageWrite:
    device: str
    offset: str
    erase_blocks: str
    payload: str
    condition: str
    source: str


@dataclass(frozen=True)
class X17Artifact:
    path: str
    size_bytes: int
    sha256: str
    role: str
    format_state: str


@dataclass(frozen=True)
class X17NestedCapsule:
    capsule_member: str
    capsule_sha256: str
    signer_pem_sha256: str
    signer_spki_sha256: str
    signer_key_bits: int
    held_root_path: str
    held_root_pem_sha256: str
    held_root_spki_sha256: str
    signature_scheme: str
    cert_signature_state: str
    bootstrap_signature_state: str
    payload_signature_state: str
    external_trust_state: str
    writer_sha256: str
    writer_state: str
    inner_artifacts: tuple[X17Artifact, ...]


@dataclass(frozen=True)
class X17InnerMediaAnalysis:
    board_target: str
    model: str
    archive_path: str
    archive_size_bytes: int
    archive_sha256: str
    state: str
    vendor_tree_state: str
    first_stage_state: str
    sd_load_contract_state: str
    recovery_writer_state: str
    artifacts: tuple[X17Artifact, ...]
    nested_capsule: Optional[X17NestedCapsule]
    storage_writes: tuple[X17StorageWrite, ...]
    proof_facets: tuple[X17ProofFacet, ...]
    blockers: tuple[str, ...]
    proof_ceiling: str

    receipt_verified = property(lambda self: False)
    archive_identity_verified = property(lambda self: False)
    inner_members_verified = property(lambda self: False)
    host_artifact_materialization_authorized = property(lambda self: False)
    external_media_write_authorized = property(lambda self: False)
    operator_boot_authorized = property(lambda self: False)
    vendor_storage_write_authorized = property(lambda self: False)
    dcent_payload_substitution_authorized = property(lambda self: False)
    dcent_install_authorized = property(lambda self: False)
    persistent_install_authorized = property(lambda self: False)
    cold_boot_witnessed = property(lambda self: False)
    device_contact = property(lambda self: "none")
    network_contact = property(lambda self: "none")
    execution_state = property(lambda self: "not_started")
    proof_scope = property(lambda self: "unverified")

    def to_dict(self) -> dict:
        return {}


@dataclass(frozen=True)
class X17HostArtifactResult:
    analysis: X17InnerMediaAnalysis
    state: str
    output_directory: str
    executed: bool
    message: str

    receipt_verified = property(lambda self: False)
    host_artifact_written_verified = property(lambda self: False)
    external_media_write_authorized = property(lambda self: False)
    operator_boot_authorized = property(lambda self: False)
    vendor_storage_write_authorized = property(lambda self: False)
    dcent_payload_substitution_authorized = property(lambda self: False)
    dcent_install_authorized = property(lambda self: False)
    persistent_install_authorized = property(lambda self: False)
    cold_boot_witnessed = property(lambda self: False)
    device_contact = property(lambda self: "none")
    network_contact = property(lambda self: "none")

    def to_dict(self) -> dict:
        return {}


@dataclass(frozen=True)
class _Profile:
    board_target: str
    model: str
    relative_path: str
    size_bytes: int
    sha256: str
    prefix_mode: str
    members: tuple[X17MemberPin, ...]
    capsule_member: str = ""
    complete_vendor_tree: bool = False
    recovery_script_sha256: str = ""
    recovery_script_bytes: int = 0
    recovery_ramdisk_uncompressed_sha256: str = ""
    held_root_relative_path: str = ""


def _pin(path: str, size: int, digest: str, role: str) -> X17MemberPin:
    return X17MemberPin(path, size, digest, role)


_COMMON_DTB = "10a0199be8a638c4bf319a623362a89b6bee38f732ab00204df499a2f25ad2ea"
_COMMON_KERNEL = "85f7da5f8205a684acb057ce7268d2e395bc4f39e5ae4c088bbf4ede1fcb638f"
_RECOVERY_BOOT = "1bb18abbecbd45c33f81a9d5d3175b7f723d3fa87fb5d18a79462680e8c486bf"
_NAND_BOOT = "8ddf0498b19949fcf52cb186c5e31dfb27c06e410817c9193424a44604736648"
_E_RECOVERY_RAMDISK = "5fd4fa9f5af0192fc9134813c54e5acdcbe80e6d4cb565f4b88cb785cf6fbdfd"
_HELD_SIGNING_ROOT = (
    "research/extractions/vnish-s19-xil-1.2.7/rootfs/etc/keys/master-public.pem"
)


def _signed_members(model: str, capsule_size: int, capsule_sha: str) -> tuple[X17MemberPin, ...]:
    return (
        _pin(
            f"Antminer-{model}-2.0.4-original.tar.gz",
            capsule_size,
            capsule_sha,
            "signed-vendor-capsule",
        ),
        _pin(
            "devicetree.dtb",
            7_578,
            "7df5486a4e88a159c5f22d20a51e36c40d1bbe10a3db8695f0c33fecc4dafbfb",
            "resident-first-stage-sd-dtb",
        ),
        _pin(
            "passwd.txt",
            5,
            "8c6976e5b5410415bde908bd4dee15dfb167a9c873fc4bb8a81f6f2ab448a918",
            "vendor-recovery-input",
        ),
        _pin(
            "uImage",
            4_070_312,
            "02cb4168dde354c753d2ebb3ed4a8cd6bc84beac743adec339f9d1c092e9842e",
            "resident-first-stage-sd-kernel",
        ),
        _pin(
            "uramdisk.image.gz",
            13_288_270,
            "199446967dca4668a698b1c97324f9ddb6d4b0a1c7a2a5d22575d7267c5a417e",
            "resident-first-stage-sd-ramdisk",
        ),
    )


X17_PROFILES: Final[dict[str, _Profile]] = {
    # This evidence-specific key is deliberately not the registered
    # `am2-s17p` target, which conflates S17 and S17 Pro.  Exact S17-labelled
    # held bytes do not authorize either registered model route.
    "am2-xil-s17-original": _Profile(
        "am2-xil-s17-original",
        "Antminer S17",
        "research/firmware-archive/vnish-farm-2026-05-01/antminer/older_models/SD_Antminer-S17-2.0.4-original.zip",
        29_645_253,
        "54b0857bf5e3f8324cda9ce47a4fac3dce2b5f6d7500beb8b3cebf644a48fede",
        "root",
        _signed_members(
            "S17", 12_433_413, "2622c14fefc6e88a7a2917aa90dca333eaa31f39909e34590f3e49c19b85097c"
        ),
        "Antminer-S17-2.0.4-original.tar.gz",
        False,
        "cc9b035ed08121f83a821aa99d5cfb0a5f062d22779df5a0f9b36ab59f48421b",
        4_950,
        "46c233e0021fd7cf2df60cca40350c089df0a9a7b6d1fea6f9d82e79adf08119",
        _HELD_SIGNING_ROOT,
    ),
    "am2-s17plus": _Profile(
        "am2-s17plus",
        "Antminer S17+",
        "research/firmware-archive/vnish-farm-2026-05-01/antminer/older_models/SD_Antminer-S17+-2.0.4-original.zip",
        34_294_608,
        "1f5ebc1fef812803a0ea8b6184bf1bb2c162a0c49bae42fc257a1d955aa2fca9",
        "root",
        _signed_members(
            "S17+", 17_082_766, "1ac532d263fde15e554320c09112a5c1e2a416b0f9a1dc072f44011c1d95b471"
        ),
        "Antminer-S17+-2.0.4-original.tar.gz",
        False,
        "cc9b035ed08121f83a821aa99d5cfb0a5f062d22779df5a0f9b36ab59f48421b",
        4_950,
        "46c233e0021fd7cf2df60cca40350c089df0a9a7b6d1fea6f9d82e79adf08119",
        _HELD_SIGNING_ROOT,
    ),
    "am2-t17plus": _Profile(
        "am2-t17plus",
        "Antminer T17+",
        "research/firmware-archive/vnish-farm-2026-05-01/antminer/older_models/SD_Antminer-T17+-2.0.4-original.zip",
        34_277_451,
        "a28b7eabcff289af1a771c216b0dc83e3d5ea716fec30d73f04c51586d3915ea",
        "root",
        _signed_members(
            "T17+", 17_065_609, "b8e9e313ac0584bfe459bf76f9eb67eba79d10d64be05e019075b7bd38607b27"
        ),
        "Antminer-T17+-2.0.4-original.tar.gz",
        False,
        "cc9b035ed08121f83a821aa99d5cfb0a5f062d22779df5a0f9b36ab59f48421b",
        4_950,
        "46c233e0021fd7cf2df60cca40350c089df0a9a7b6d1fea6f9d82e79adf08119",
        _HELD_SIGNING_ROOT,
    ),
    "am2-t17": _Profile(
        "am2-t17",
        "Antminer T17",
        "research/firmware-archive/vnish-farm-2026-05-01/antminer/older_models/SD_Antminer-T17-2.0.4-original.zip",
        42_057_503,
        "18dddab5ddb1e899a0b4eb7c88ff2fb3faf250ae157389a3f66ad93be6baab73",
        "root",
        _signed_members(
            "T17", 24_845_663, "801d1e1ce54f384b12fef872330dc88909e21bb8e2270706d8f4a9be001d8dd9"
        ),
        "Antminer-T17-2.0.4-original.tar.gz",
        False,
        "cc9b035ed08121f83a821aa99d5cfb0a5f062d22779df5a0f9b36ab59f48421b",
        4_950,
        "46c233e0021fd7cf2df60cca40350c089df0a9a7b6d1fea6f9d82e79adf08119",
        _HELD_SIGNING_ROOT,
    ),
    "am2-s17e": _Profile(
        "am2-s17e",
        "Antminer S17e",
        "research/firmware-archive/vnish-farm-2026-05-01/stock/x17/s17e/SD-S17e.zip",
        48_844_056,
        "74b8b553e39b487a382cb7f1a6def12ba06630bfb6923640650db953fe9f2bbc",
        "single-directory",
        (
            _pin("BOOT.bin", 2_751_032, _RECOVERY_BOOT, "sd-first-stage"),
            _pin("devicetree.dtb", 7_650, _COMMON_DTB, "sd-device-tree"),
            _pin("uImage", 4_006_832, _COMMON_KERNEL, "sd-kernel"),
            _pin("uramdisk.image.gz", 27_125_535, _E_RECOVERY_RAMDISK, "sd-recovery-ramdisk"),
            _pin("bin/BOOT.bin", 2_735_664, _NAND_BOOT, "nand-first-stage"),
            _pin("bin/devicetree.dtb", 7_650, _COMMON_DTB, "nand-device-tree"),
            _pin(
                "bin/md5_info",
                33,
                "6c97ed4f856cf21ca8b298bfdf8a22804113be83fdffe7687c0d15570535d1f9",
                "ramdisk-md5",
            ),
            _pin(
                "bin/runme.sh",
                1_571,
                "755088b87278c328798b9180266ae1128dece8ca863cd621c1dc5fedaa010c59",
                "web-update-writer",
            ),
            _pin("bin/uImage", 4_006_832, _COMMON_KERNEL, "nand-kernel"),
            _pin(
                "bin/uramdisk.image.gz",
                13_217_453,
                "b54206e6de0bb768638050fbc35e36a433958071e82db0a4791045f2ef0d882c",
                "nand-ramdisk",
            ),
            _pin(
                "bin/version",
                5,
                "d674b48922620ae7aa7f79261cd65d14cf081d2894bb2f23402965fc1cd3b6d0",
                "vendor-version",
            ),
        ),
        complete_vendor_tree=True,
        recovery_script_sha256="fd967655563620fbc26cbac52441c44b9d8e8301356435371de8898f1633dada",
        recovery_script_bytes=2_739,
        recovery_ramdisk_uncompressed_sha256="0d300dd736e88c2445e413dad56a6368ad86a234f2f3929517b4f94eb35b5972",
    ),
    "am2-t17e": _Profile(
        "am2-t17e",
        "Antminer T17e",
        "research/firmware-archive/vnish-farm-2026-05-01/stock/x17/t17e/SD_T17e.zip",
        48_748_519,
        "5eca68d32fbe724b43a2e66ba9d7d8102efa3f41dee67442c2bbc2d95eb8f238",
        "single-directory",
        (
            _pin("BOOT.bin", 2_751_032, _RECOVERY_BOOT, "sd-first-stage"),
            _pin("devicetree.dtb", 7_650, _COMMON_DTB, "sd-device-tree"),
            _pin(
                ".DS_Store",
                8_196,
                "bd3b9100bde8798965c112c4897654cba6d8dfa32178b82518b04062ab1a740a",
                "vendor-metadata",
            ),
            _pin("uImage", 4_006_832, _COMMON_KERNEL, "sd-kernel"),
            _pin("uramdisk.image.gz", 27_125_535, _E_RECOVERY_RAMDISK, "sd-recovery-ramdisk"),
            _pin("bin/BOOT.bin", 2_735_664, _NAND_BOOT, "nand-first-stage"),
            _pin("bin/devicetree.dtb", 7_650, _COMMON_DTB, "nand-device-tree"),
            _pin("bin/uImage", 4_006_832, _COMMON_KERNEL, "nand-kernel"),
            _pin(
                "bin/uramdisk.image.gz",
                12_991_279,
                "4a883f91f36cd9755fd8686d4756e5db6ae29555bd950896c50771d9842b26ab",
                "nand-ramdisk",
            ),
        ),
        complete_vendor_tree=True,
        recovery_script_sha256="fd967655563620fbc26cbac52441c44b9d8e8301356435371de8898f1633dada",
        recovery_script_bytes=2_739,
        recovery_ramdisk_uncompressed_sha256="0d300dd736e88c2445e413dad56a6368ad86a234f2f3929517b4f94eb35b5972",
    ),
}


_PLUS_CAPSULE_MEMBERS: Final[dict[str, tuple[int, str]]] = {
    "cert.pem": (800, "9d9c7107feab331b3a4da3f3493cf33abbd5991915ce372b2cd70c6a7af80071"),
    "cert.pem.sig": (512, "bcc4bc52a7f8703dfd854b229d06939996c2e21b5250ce56e34e7a2e0b728dbb"),
    "runme.sh": (1_136, "ace492fa8fad72678dc44eb49b679635dc02541ebdf47910b78b70593f5efe1c"),
    "runme.sh.sig": (512, "5148503d6464a1d2cccf785cc773f7d164a8192a2fb5608c60ea93aab2386a1a"),
}


_PLUS_FW_PROFILE: Final[dict[str, tuple[int, str, str]]] = {
    "BOOT.bin": (2_735_664, _NAND_BOOT, "nand-first-stage"),
    "devicetree.dtb": (7_650, _COMMON_DTB, "nand-device-tree"),
    "runme.sh": (
        879,
        "6dd75978a67451c04c12eab1be2bbbf153962f1ec3e143786c8addb818e976be",
        "nand-writer",
    ),
    "uImage": (4_006_832, _COMMON_KERNEL, "nand-kernel"),
}


_SIGNED_FW_FIXED_PROFILES: Final[dict[str, dict[str, tuple[int, str, str]]]] = {
    "am2-xil-s17-original": {
        "runme.sh": (
            881,
            "f3717784caff75065b75aeefc4b9610ba4f79de5351f40cd557e9c3ae040aa9c",
            "nand-writer",
        ),
    },
    "am2-s17plus": _PLUS_FW_PROFILE,
    "am2-t17plus": _PLUS_FW_PROFILE,
    "am2-t17": {
        "runme.sh": (
            450,
            "75e5e09d02240cc0346f9768bb4996846efb23a16882f85a0976e11297221712",
            "nand-writer",
        ),
    },
}


_SIGNED_CAPSULE_VARIABLES: Final[dict[str, dict[str, tuple[int, str]]]] = {
    "am2-xil-s17-original": {
        "fw.tar.gz": (
            12_428_657,
            "615f17460a5f0672ac7bf91964ac9665b1a5f527e5fe7800fe32a04582a94a4f",
        ),
        "fw.tar.gz.sig": (512, "45346bf16da2f651da013829566996ab8fc5658972948ad200ef5ac28568eb85"),
        "uramdisk.image.gz": (
            12_787_134,
            "bb03e470db981a045cb63229e2a76d8c2e3d2ec78a3314bef41e618442e7960e",
        ),
    },
    "am2-s17plus": {
        "fw.tar.gz": (
            17_087_998,
            "b6182b88f89861aa065bef12ca50e5ef59114446487d2128f1e7f1ba9243e219",
        ),
        "fw.tar.gz.sig": (512, "397d48e5fa73010c5d0bba4b6a33775baaa853b24ebcbe69a67abcd72a158f97"),
        "uramdisk.image.gz": (
            12_792_524,
            "3281e2e422955c5d26706ed4a57bfae55fa6a731cdcc8354cc913b9efab5af10",
        ),
    },
    "am2-t17plus": {
        "fw.tar.gz": (
            17_071_209,
            "8cce90bb75ec1b160c4fb64482783066f94b752fda16a33b5d28b87332d61dcd",
        ),
        "fw.tar.gz.sig": (512, "1c22f3eac39b37ab8adbcd91f93f70def22aaa425d0fe4d612e413b48d637028"),
        "uramdisk.image.gz": (
            12_777_459,
            "8352bddcdf9cbf40a3d9782bc9b3919f4bcd58dd6e6b99b676b1be262fa5c47c",
        ),
    },
    "am2-t17": {
        "fw.tar.gz": (
            24_839_224,
            "611dd8c3a4908f05473b4382c01ecb56f121bb2fd2045f9162c77b0edc60780c",
        ),
        "fw.tar.gz.sig": (512, "15359806bfb220b5a0740ea87797c4b92e879b86af1f9e62b17c37ccef8f048c"),
        "uramdisk.image.gz": (
            25_426_256,
            "53a3bdc6cdb463acf28180029a3b9bc344ab2dc17aeae55d89514b5ccff65ec4",
        ),
    },
}


_SIGNED_COMMON_CONFIG_WRITES = (
    X17StorageWrite(
        "/config/dropbear",
        "filesystem",
        "unlink",
        "dropbear symlink entry",
        "path is a symbolic link",
        "signed nested runme.sh",
    ),
    X17StorageWrite(
        "/config/scanfreqdone",
        "filesystem",
        "unlink",
        "existing scan-frequency marker",
        "unconditional after member writes",
        "signed nested runme.sh",
    ),
)


_PLUS_WRITES = (
    X17StorageWrite(
        "/dev/mtd0", "0x0", "0x40", "BOOT.bin", "member exists", "signed nested runme.sh"
    ),
    X17StorageWrite(
        "/dev/mtd0", "0x1A00000", "0x1", "devicetree.dtb", "member exists", "signed nested runme.sh"
    ),
    X17StorageWrite(
        "/dev/mtd0", "0x2000000", "0x40", "uImage", "member exists", "signed nested runme.sh"
    ),
    X17StorageWrite(
        "/dev/mtd1", "0x0", "0x100", "uramdisk.image.gz", "member exists", "signed nested runme.sh"
    ),
    X17StorageWrite(
        "/dev/mtd4",
        "0x0",
        "0x100",
        "uramdisk.image.gz",
        "member and device exist",
        "signed nested runme.sh",
    ),
    *_SIGNED_COMMON_CONFIG_WRITES,
)


_RAMDISK_ONLY_WRITES = (
    X17StorageWrite(
        "/dev/mtd1", "0x0", "0x100", "uramdisk.image.gz", "member exists", "signed nested runme.sh"
    ),
    X17StorageWrite(
        "/dev/mtd4",
        "0x0",
        "0x100",
        "uramdisk.image.gz",
        "member and device exist",
        "signed nested runme.sh",
    ),
    *_SIGNED_COMMON_CONFIG_WRITES,
)


_SIGNED_WRITES: Final[dict[str, tuple[X17StorageWrite, ...]]] = {
    "am2-xil-s17-original": _RAMDISK_ONLY_WRITES,
    "am2-s17plus": _PLUS_WRITES,
    "am2-t17plus": _PLUS_WRITES,
    "am2-t17": _RAMDISK_ONLY_WRITES,
}


_SIGNED_WRITER_STATES: Final[dict[str, str]] = {
    "am2-xil-s17-original": "exact-conditional-mtd1-mtd4-ramdisk-writer-pinned",
    "am2-s17plus": "exact-conditional-mtd0-mtd1-mtd4-writer-pinned",
    "am2-t17plus": "exact-conditional-mtd0-mtd1-mtd4-writer-pinned",
    "am2-t17": "exact-conditional-mtd1-mtd4-ramdisk-writer-pinned",
}


_E_WRITES = (
    X17StorageWrite(
        "/dev/mtd0", "0x0", "0x40", "bin/BOOT.bin", "member exists", "embedded SD recovery script"
    ),
    X17StorageWrite(
        "/dev/mtd0",
        "0x800000",
        "0x40",
        "bin/BOOT.bin",
        "member exists",
        "embedded SD recovery script",
    ),
    X17StorageWrite(
        "/dev/mtd0",
        "0x1000000",
        "0x40",
        "bin/BOOT.bin",
        "member exists",
        "embedded SD recovery script",
    ),
    X17StorageWrite(
        "/dev/mtd0",
        "0x1A00000",
        "0x1",
        "bin/devicetree.dtb",
        "member exists",
        "embedded SD recovery script",
    ),
    X17StorageWrite(
        "/dev/mtd0",
        "0x2000000",
        "0x40",
        "bin/uImage",
        "member exists",
        "embedded SD recovery script",
    ),
    X17StorageWrite(
        "/dev/mtd1",
        "0x0",
        "0x100",
        "bin/uramdisk.image.gz",
        "member exists",
        "embedded SD recovery script",
    ),
    X17StorageWrite(
        "/dev/mtd4",
        "0x0",
        "0x100",
        "bin/uramdisk.image.gz",
        "member exists",
        "embedded SD recovery script",
    ),
    X17StorageWrite(
        "/config",
        "filesystem",
        "recursive-delete",
        "all existing configuration entries",
        "bin/uramdisk.image.gz exists",
        "embedded SD recovery script",
    ),
)


_PRIVATE_PROFILE_ROWS = tuple(
    (
        key,
        (
            profile.board_target,
            profile.model,
            profile.relative_path,
            profile.size_bytes,
            profile.sha256,
            profile.prefix_mode,
            tuple(
                (member.path, member.size_bytes, member.sha256, member.role)
                for member in profile.members
            ),
            profile.capsule_member,
            profile.complete_vendor_tree,
            profile.recovery_script_sha256,
            profile.recovery_script_bytes,
            profile.recovery_ramdisk_uncompressed_sha256,
            profile.held_root_relative_path,
        ),
    )
    for key, profile in X17_PROFILES.items()
)
_PRIVATE_PLUS_CAPSULE_ROWS = tuple(
    (key, value[0], value[1]) for key, value in _PLUS_CAPSULE_MEMBERS.items()
)
_PRIVATE_FIXED_ROWS = tuple(
    (target, tuple((key, *value) for key, value in values.items()))
    for target, values in _SIGNED_FW_FIXED_PROFILES.items()
)
_PRIVATE_VARIABLE_ROWS = tuple(
    (target, tuple((key, *value) for key, value in values.items()))
    for target, values in _SIGNED_CAPSULE_VARIABLES.items()
)
_PRIVATE_WRITE_ROWS = tuple(
    (
        target,
        tuple(
            (
                item.device,
                item.offset,
                item.erase_blocks,
                item.payload,
                item.condition,
                item.source,
            )
            for item in values
        ),
    )
    for target, values in _SIGNED_WRITES.items()
)
_PRIVATE_E_WRITE_ROWS = tuple(
    (
        item.device,
        item.offset,
        item.erase_blocks,
        item.payload,
        item.condition,
        item.source,
    )
    for item in _E_WRITES
)
_PRIVATE_WRITER_STATE_ROWS = tuple(_SIGNED_WRITER_STATES.items())


def x17_inner_media_profiles() -> tuple[str, ...]:
    """Return the six exact evidence-profile identifiers without filesystem contact."""

    return tuple(sorted(X17_PROFILES))


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _is_reparse(metadata: os.stat_result) -> bool:
    return bool((getattr(metadata, "st_file_attributes", 0) or 0) & 0x400)


def _metadata(metadata: os.stat_result) -> tuple[int, ...]:
    return (
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_mode,
        metadata.st_nlink,
        metadata.st_size,
        metadata.st_mtime_ns,
        metadata.st_ctime_ns,
        getattr(metadata, "st_file_attributes", 0) or 0,
    )


def _component_paths(path: Path) -> tuple[Path, ...]:
    return tuple(reversed((path, *path.parents)))


def _receipt_locator(receipt: tuple[int, ...]) -> tuple[int, ...]:
    return receipt[0], receipt[1], receipt[2], receipt[3], receipt[7]


def _directory_locator(receipt: tuple[int, ...]) -> tuple[int, ...]:
    return receipt[0], receipt[1], receipt[2], receipt[7]


def _component_receipts(path: Path) -> tuple[tuple[int, ...], ...]:
    receipts: list[tuple[int, ...]] = []
    for component in _component_paths(path):
        try:
            info = os.lstat(component)
        except OSError as exc:
            raise Am2X17InnerMediaError(f"path component is unavailable: {exc}") from exc
        if stat.S_ISLNK(info.st_mode) or _is_reparse(info):
            raise Am2X17InnerMediaError("path component symlink/reparse point refused")
        receipts.append(_metadata(info))
    return tuple(receipts)


def _safe_path(name: str) -> None:
    if not name or "\x00" in name or "\\" in name:
        raise Am2X17InnerMediaError(f"unsafe archive member path: {name!r}")
    if name.startswith("/") or (
        len(name) >= 2 and name[0].isascii() and name[0].isalpha() and name[1] == ":"
    ):
        raise Am2X17InnerMediaError(f"absolute archive member refused: {name!r}")
    trimmed = name[:-1] if name.endswith("/") else name
    parts = PurePosixPath(trimmed).parts
    if not trimmed or any(part in {"", ".", ".."} for part in parts):
        raise Am2X17InnerMediaError(f"unsafe archive member path: {name!r}")


def _profile(target: str) -> _Profile:
    if type(target) is not str:
        raise Am2X17InnerMediaError("X17 target must be a plain string")
    canonical = target.strip().lower()
    result = X17_PROFILES.get(canonical)
    if result is None:
        raise Am2X17InnerMediaError(
            f"unsupported X17 target {canonical!r}; expected one of: "
            + ", ".join(sorted(X17_PROFILES))
        )
    return result


def _resolve_source(corpus_root: Path, profile: _Profile) -> tuple[Path, Path]:
    if type(corpus_root) not in {str, type(Path())}:
        raise Am2X17InnerMediaError("corpus root must be a plain string or Path")
    supplied = Path(corpus_root)
    if any(part == ".." for part in supplied.parts):
        raise Am2X17InnerMediaError("corpus root traversal is refused")
    root = supplied if supplied.is_absolute() else Path(os.getcwd()) / supplied
    root_receipts = _component_receipts(root)
    if not stat.S_ISDIR(root_receipts[-1][2]):
        raise Am2X17InnerMediaError("corpus root must be a real directory")
    relative = PurePosixPath(profile.relative_path)
    if relative.is_absolute() or any(part in {"", ".", ".."} for part in relative.parts):
        raise Am2X17InnerMediaError("internal held-archive path is unsafe")
    return root.joinpath(*relative.parts), root


def _snapshot_exact_regular_file(
    source: Path,
    expected_size: int,
    expected_sha256: str,
    maximum_size: int,
    label: str,
) -> bytes:
    if expected_size < 0 or expected_size > maximum_size:
        raise Am2X17InnerMediaError(f"{label} exceeds the parser admission ceiling")
    before_components = _component_receipts(source)
    before = before_components[-1]
    if not stat.S_ISREG(before[2]) or before[3] != 1:
        raise Am2X17InnerMediaError(f"{label} must be one singly-linked regular file")
    if before[4] != expected_size:
        raise Am2X17InnerMediaError(f"{label} size does not match the exact profile")
    flags = (
        os.O_RDONLY
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    try:
        descriptor = os.open(source, flags)
    except OSError as exc:
        raise Am2X17InnerMediaError(f"cannot open {label} safely: {exc}") from exc
    try:
        opened_info = os.fstat(descriptor)
        opened = _metadata(opened_info)
        if (
            not stat.S_ISREG(opened_info.st_mode)
            or _is_reparse(opened_info)
            or opened_info.st_nlink != 1
            or opened[:6] + opened[7:] != before[:6] + before[7:]
        ):
            raise Am2X17InnerMediaError(f"{label} identity changed while opening")
        remaining = expected_size
        chunks: list[bytes] = []
        digest = hashlib.sha256()
        while remaining:
            chunk = os.read(descriptor, min(1024 * 1024, remaining))
            if not chunk:
                raise Am2X17InnerMediaError(f"{label} was truncated while reading")
            if len(chunk) > remaining:
                raise Am2X17InnerMediaError(f"{label} reader exceeded its exact bound")
            chunks.append(chunk)
            digest.update(chunk)
            remaining -= len(chunk)
        if os.read(descriptor, 1):
            raise Am2X17InnerMediaError(f"{label} grew while reading")
        final_info = os.fstat(descriptor)
        if (
            not stat.S_ISREG(final_info.st_mode)
            or _is_reparse(final_info)
            or final_info.st_nlink != 1
            or _metadata(final_info) != opened
        ):
            raise Am2X17InnerMediaError(f"{label} identity changed while reading")
        if digest.hexdigest() != expected_sha256:
            raise Am2X17InnerMediaError(f"{label} SHA256 does not match the exact profile")
        after_components = _component_receipts(source)
        if after_components != before_components:
            raise Am2X17InnerMediaError(f"{label} path changed while reading")
        return b"".join(chunks)
    finally:
        os.close(descriptor)


def _normalized_zip_members(
    archive: zipfile.ZipFile,
    profile: _Profile,
) -> dict[str, bytes]:
    infos = archive.infolist()
    if not 0 < len(infos) <= MAX_ARCHIVE_MEMBERS:
        raise Am2X17InnerMediaError("ZIP member count is outside bounded policy")
    prefix: Optional[str] = None
    result: dict[str, bytes] = {}
    raw_names: set[str] = set()
    total = 0
    for info in infos:
        _safe_path(info.filename)
        if info.filename in raw_names:
            raise Am2X17InnerMediaError("duplicate ZIP member name refused")
        raw_names.add(info.filename)
        if info.flag_bits & 1:
            raise Am2X17InnerMediaError("encrypted ZIP member refused")
        mode = info.external_attr >> 16
        file_type = stat.S_IFMT(mode)
        if file_type == stat.S_IFLNK:
            raise Am2X17InnerMediaError("ZIP symlink member refused")
        if file_type not in {0, stat.S_IFREG, stat.S_IFDIR}:
            raise Am2X17InnerMediaError("ZIP special-file member refused")
        parts = PurePosixPath(info.filename.rstrip("/")).parts
        if profile.prefix_mode == "single-directory":
            if len(parts) < 1:
                raise Am2X17InnerMediaError("missing ZIP root directory")
            if prefix is None:
                prefix = parts[0]
            if parts[0] != prefix:
                raise Am2X17InnerMediaError("ZIP has multiple root prefixes")
            normalized = "/".join(parts[1:])
        else:
            normalized = "/".join(parts)
        if info.is_dir():
            continue
        if not normalized:
            raise Am2X17InnerMediaError("regular ZIP member normalizes to empty path")
        if normalized in result:
            raise Am2X17InnerMediaError("duplicate normalized ZIP member refused")
        if not 0 <= info.file_size <= MAX_MEMBER_BYTES:
            raise Am2X17InnerMediaError("ZIP member exceeds bounded size")
        total += info.file_size
        if total > MAX_DECLARED_BYTES:
            raise Am2X17InnerMediaError("ZIP payload exceeds bounded size")
        data = archive.read(info)
        if len(data) != info.file_size:
            raise Am2X17InnerMediaError("ZIP member read was truncated")
        result[normalized] = data
    return result


def _exact_tar(data: bytes, expected: dict[str, tuple[int, str]]) -> dict[str, bytes]:
    result: dict[str, bytes] = {}
    total = 0
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
            members = archive.getmembers()
            if not 0 < len(members) <= MAX_NESTED_MEMBERS:
                raise Am2X17InnerMediaError("nested tar member count is outside policy")
            for member in members:
                _safe_path(member.name)
                if not member.isfile() or member.issparse():
                    raise Am2X17InnerMediaError("nested tar link/special member refused")
                if member.name in result:
                    raise Am2X17InnerMediaError("duplicate nested tar member refused")
                if not 0 <= member.size <= MAX_MEMBER_BYTES:
                    raise Am2X17InnerMediaError("nested tar member exceeds bounded size")
                total += member.size
                if total > MAX_DECLARED_BYTES:
                    raise Am2X17InnerMediaError("nested tar payload exceeds bounded size")
                handle = archive.extractfile(member)
                if handle is None:
                    raise Am2X17InnerMediaError("nested regular member has no stream")
                result[member.name] = handle.read()
    except (tarfile.TarError, EOFError) as exc:
        raise Am2X17InnerMediaError(f"invalid nested tar-gzip: {exc}") from exc
    if set(result) != set(expected):
        raise Am2X17InnerMediaError("nested tar member set does not match exact profile")
    for name, (size, digest) in expected.items():
        if len(result[name]) != size or _sha256(result[name]) != digest:
            raise Am2X17InnerMediaError(f"nested tar member identity mismatch: {name}")
    return result


def _validate_uboot(data: bytes, expected_type: int) -> str:
    if len(data) < 64:
        raise Am2X17InnerMediaError("legacy U-Boot image is truncated")
    fields = struct.unpack(">7I4B32s", data[:64])
    magic, header_crc, _, payload_size, _, _, payload_crc = fields[:7]
    image_type = fields[9]
    if magic != 0x27051956 or image_type != expected_type:
        raise Am2X17InnerMediaError("legacy U-Boot header magic/type mismatch")
    header = bytearray(data[:64])
    header[4:8] = b"\x00" * 4
    if binascii.crc32(header) & 0xFFFFFFFF != header_crc:
        raise Am2X17InnerMediaError("legacy U-Boot header CRC mismatch")
    payload = data[64:]
    if len(payload) != payload_size or binascii.crc32(payload) & 0xFFFFFFFF != payload_crc:
        raise Am2X17InnerMediaError("legacy U-Boot payload size/CRC mismatch")
    return fields[11].rstrip(b"\x00").decode("ascii", "replace")


def _validate_zynq_boot(data: bytes, require_sd_contract: bool) -> str:
    if len(data) < 0x4C:
        raise Am2X17InnerMediaError("Zynq boot image is truncated")
    words = struct.unpack_from("<19I", data, 0)
    if words[:8] != (0xEAFFFFFE,) * 8 or words[8:10] != (0xAA995566, 0x584C4E58):
        raise Am2X17InnerMediaError("Zynq boot header magic mismatch")
    if (~sum(words[8:18])) & 0xFFFFFFFF != words[18]:
        raise Am2X17InnerMediaError("Zynq boot header checksum mismatch")
    required = (
        b"kernel_image=uImage",
        b"ramdisk_image=uramdisk.image.gz",
        b"devicetree_image=devicetree.dtb",
        b"fatload mmc 0",
        b"sdboot=",
    )
    if require_sd_contract and any(marker not in data for marker in required):
        raise Am2X17InnerMediaError("Zynq first stage lacks the exact loose-file SD load contract")
    return (
        "zynq-header-checksum-and-sd-contract-verified"
        if require_sd_contract
        else "zynq-header-checksum-verified"
    )


def _validate_dtb(data: bytes) -> str:
    if len(data) < 8 or data[:4] != b"\xd0\x0d\xfe\xed":
        raise Am2X17InnerMediaError("DTB magic mismatch")
    if struct.unpack_from(">I", data, 4)[0] != len(data):
        raise Am2X17InnerMediaError("DTB declared size mismatch")
    return "fdt-header-and-size-verified"


def _embedded_script(ext4: bytes, expected_size: int, expected_sha256: str) -> bool:
    position = 0
    while True:
        position = ext4.find(b"#!/bin/sh", position)
        if position < 0:
            return False
        end = ext4.find(b"\x00", position, position + 16 * 1024)
        if end > position:
            candidate = ext4[position:end]
            if len(candidate) == expected_size and _sha256(candidate) == expected_sha256:
                return True
        position += 2


def _validate_recovery_ramdisk(data: bytes, profile: _Profile) -> str:
    _validate_uboot(data, 3)
    try:
        ext4 = gzip.decompress(data[64:])
    except (OSError, EOFError) as exc:
        raise Am2X17InnerMediaError(f"recovery ramdisk gzip is invalid: {exc}") from exc
    if len(ext4) > MAX_RAMDISK_BYTES:
        raise Am2X17InnerMediaError("recovery ramdisk expands beyond bounded policy")
    if _sha256(ext4) != profile.recovery_ramdisk_uncompressed_sha256:
        raise Am2X17InnerMediaError("recovery ramdisk uncompressed identity mismatch")
    if len(ext4) < 1160 or ext4[1080:1082] != b"\x53\xef" or ext4[1144:1151] != b"ramdisk":
        raise Am2X17InnerMediaError("recovery ramdisk is not the pinned ext filesystem")
    if not _embedded_script(ext4, profile.recovery_script_bytes, profile.recovery_script_sha256):
        raise Am2X17InnerMediaError("pinned recovery writer script not found in ramdisk")
    return "uboot-gzip-ext-and-writer-bytes-verified"


def _artifact_format(pin: X17MemberPin, data: bytes, profile: _Profile) -> str:
    if pin.path in {"BOOT.bin", "bin/BOOT.bin"}:
        return _validate_zynq_boot(data, pin.path == "BOOT.bin")
    if pin.path.endswith("devicetree.dtb"):
        return _validate_dtb(data)
    if pin.path.endswith("uImage"):
        return "uboot-kernel-crc-verified:" + _validate_uboot(data, 2)
    if pin.path == "uramdisk.image.gz":
        return _validate_recovery_ramdisk(data, profile)
    if pin.path == "bin/uramdisk.image.gz":
        return "uboot-ramdisk-crc-verified:" + _validate_uboot(data, 3)
    return "exact-bytes-verified"


def _verify_signature(
    public_key: rsa.RSAPublicKey, signature: bytes, payload: bytes, label: str
) -> None:
    try:
        public_key.verify(signature, payload, padding.PKCS1v15(), hashes.SHA256())
    except InvalidSignature as exc:
        raise Am2X17InnerMediaError(f"embedded RSA signature is invalid: {label}") from exc


def _nested_capsule(
    profile: _Profile,
    capsule: bytes,
    held_root_pem: bytes,
    held_root_path: Path,
) -> X17NestedCapsule:
    variable = _SIGNED_CAPSULE_VARIABLES[profile.board_target]
    expected = dict(_PLUS_CAPSULE_MEMBERS)
    expected.update(
        {name: value for name, value in variable.items() if name != "uramdisk.image.gz"}
    )
    outer = _exact_tar(capsule, expected)
    try:
        loaded = serialization.load_pem_public_key(outer["cert.pem"])
    except (TypeError, ValueError) as exc:
        raise Am2X17InnerMediaError("embedded signer PEM is invalid") from exc
    if not isinstance(loaded, rsa.RSAPublicKey) or loaded.key_size != 4096:
        raise Am2X17InnerMediaError("embedded signer is not exact RSA-4096")
    try:
        root_loaded = serialization.load_pem_public_key(held_root_pem)
    except (TypeError, ValueError) as exc:
        raise Am2X17InnerMediaError("held signing-root PEM is invalid") from exc
    if not isinstance(root_loaded, rsa.RSAPublicKey) or root_loaded.key_size != 4096:
        raise Am2X17InnerMediaError("held signing root is not exact RSA-4096")
    _verify_signature(root_loaded, outer["cert.pem.sig"], outer["cert.pem"], "cert.pem")
    _verify_signature(root_loaded, outer["runme.sh.sig"], outer["runme.sh"], "runme.sh")
    _verify_signature(loaded, outer["fw.tar.gz.sig"], outer["fw.tar.gz"], "fw.tar.gz")
    spki = loaded.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    root_spki = root_loaded.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    fw_expected = dict(_SIGNED_FW_FIXED_PROFILES[profile.board_target])
    fw_expected["uramdisk.image.gz"] = (*variable["uramdisk.image.gz"], "nand-ramdisk")
    fw_identity = {name: (value[0], value[1]) for name, value in fw_expected.items()}
    inner = _exact_tar(outer["fw.tar.gz"], fw_identity)
    artifacts: list[X17Artifact] = []
    for name, (size, digest, role) in fw_expected.items():
        format_state = "exact-bytes-verified"
        if name == "BOOT.bin":
            format_state = _validate_zynq_boot(inner[name], True)
        elif name == "devicetree.dtb":
            format_state = _validate_dtb(inner[name])
        elif name == "uImage":
            format_state = "uboot-kernel-crc-verified:" + _validate_uboot(inner[name], 2)
        elif name == "uramdisk.image.gz":
            format_state = "uboot-ramdisk-crc-verified:" + _validate_uboot(inner[name], 3)
        artifacts.append(X17Artifact(name, size, digest, role, format_state))
    return X17NestedCapsule(
        capsule_member=profile.capsule_member,
        capsule_sha256=_sha256(capsule),
        signer_pem_sha256=_sha256(outer["cert.pem"]),
        signer_spki_sha256=_sha256(spki),
        signer_key_bits=loaded.key_size,
        held_root_path=str(held_root_path),
        held_root_pem_sha256=_sha256(held_root_pem),
        held_root_spki_sha256=_sha256(root_spki),
        signature_scheme="rsa-pkcs1v15-sha256",
        cert_signature_state="verified-by-held-root-artifact",
        bootstrap_signature_state="verified-by-held-root-artifact",
        payload_signature_state="verified-by-embedded-key",
        external_trust_state=(
            "cryptographically-verified-against-held-root-artifact;"
            "root-provenance-and-production-trust-not-established"
        ),
        writer_sha256=_sha256(inner["runme.sh"]),
        writer_state=_SIGNED_WRITER_STATES[profile.board_target],
        inner_artifacts=tuple(artifacts),
    )


def _register_analysis(instance: X17InnerMediaAnalysis) -> X17InnerMediaAnalysis:
    return instance


def _register_result(instance: X17HostArtifactResult, written: bool) -> X17HostArtifactResult:
    del written
    return instance


def _inspect(
    target: str,
    corpus_root: Path,
) -> tuple[X17InnerMediaAnalysis, dict[str, bytes], Path, Path]:
    profile = _profile(target)
    source, root = _resolve_source(corpus_root, profile)
    archive_bytes = _snapshot_exact_regular_file(
        source,
        profile.size_bytes,
        profile.sha256,
        MAX_ARCHIVE_BYTES,
        "held archive",
    )
    try:
        with zipfile.ZipFile(io.BytesIO(archive_bytes), "r") as archive:
            files = _normalized_zip_members(archive, profile)
    except zipfile.BadZipFile as exc:
        raise Am2X17InnerMediaError(f"invalid held ZIP: {exc}") from exc

    pins = {pin.path: pin for pin in profile.members}
    if set(files) != set(pins):
        raise Am2X17InnerMediaError("normalized ZIP member set does not match exact profile")
    artifacts: list[X17Artifact] = []
    for pin in profile.members:
        data = files[pin.path]
        if len(data) != pin.size_bytes or _sha256(data) != pin.sha256:
            raise Am2X17InnerMediaError(f"ZIP member identity mismatch: {pin.path}")
        artifacts.append(
            X17Artifact(
                pin.path, pin.size_bytes, pin.sha256, pin.role, _artifact_format(pin, data, profile)
            )
        )

    nested = None
    if profile.capsule_member:
        relative_root = PurePosixPath(profile.held_root_relative_path)
        if relative_root.is_absolute() or any(
            part in {"", ".", ".."} for part in relative_root.parts
        ):
            raise Am2X17InnerMediaError("internal signing-root path is unsafe")
        root_path = root.joinpath(*relative_root.parts)
        held_root_pem = _snapshot_exact_regular_file(
            root_path,
            800,
            "9d9c7107feab331b3a4da3f3493cf33abbd5991915ce372b2cd70c6a7af80071",
            800,
            "held signing root",
        )
        nested = _nested_capsule(
            profile,
            files[profile.capsule_member],
            held_root_pem,
            root_path,
        )
    is_signed_capsule = not profile.complete_vendor_tree
    canonical_writes = _SIGNED_WRITES[profile.board_target] if is_signed_capsule else _E_WRITES
    writes = tuple(
        X17StorageWrite(
            item.device,
            item.offset,
            item.erase_blocks,
            item.payload,
            item.condition,
            item.source,
        )
        for item in canonical_writes
    )
    if is_signed_capsule:
        capsule_has_first_stage = bool(
            nested and any(item.path == "BOOT.bin" for item in nested.inner_artifacts)
        )
        state = "exact-resident-first-stage-dependent-bundle-and-signed-nand-capsule-verified"
        tree_state = "incomplete-without-compatible-resident-first-stage-and-selector"
        first_stage = (
            "nested-nand-first-stage-pinned-but-no-root-sd-first-stage"
            if capsule_has_first_stage
            else "no-root-or-nested-first-stage-pinned"
        )
        load_contract = (
            "nested-first-stage-contract-pinned-root-activation-unproved"
            if capsule_has_first_stage
            else "root-loose-file-payload-formats-pinned-resident-first-stage-contract-unproved"
        )
        writer_state = (
            "signed-nested-conditional-writer-and-embedded-recovery-script-pinned"
            if capsule_has_first_stage
            else "signed-nested-conditional-ramdisk-writer-and-embedded-recovery-script-pinned"
        )
        facets = (
            X17ProofFacet("outer_member_identity", "proven", "five exact root members"),
            X17ProofFacet(
                "capsule_payload_signature",
                "proven",
                "RSA-4096 PKCS1v1.5 SHA-256 under embedded key",
            ),
            X17ProofFacet(
                "held_signing_root",
                "proven",
                "all signatures verify against the separately held exact public-key artifact",
            ),
            X17ProofFacet(
                "root_provenance",
                "missing",
                "the held public key has no independent production provenance anchor",
            ),
            X17ProofFacet("root_sd_first_stage", "missing", "outer ZIP contains no BOOT.bin"),
            X17ProofFacet(
                "physical_sd_selector", "missing", "no controller-bound selector witness"
            ),
            X17ProofFacet(
                "vendor_nand_writer", "proven", "exact signed nested runme.sh and effective members"
            ),
        )
        blockers = (
            "The root media tree has no BOOT.bin and depends on compatible resident boot firmware.",
            "The physical SD selector and cold-boot sequence are not independently witnessed.",
            "The held signing-root artifact verifies the chain, but its production provenance is not independently anchored.",
            "The vendor writer is destructive NAND evidence and grants no execution authority.",
            "No DCENT_OS payload/container/signature substitution contract is proven.",
        )
        ceiling = "Exact host bundle, embedded recovery ramdisk, held-root-verified vendor capsule, and NAND map; no standalone SD first stage, independently proven root provenance, physical boot, or DCENT install proof."
    else:
        state = "exact-complete-loose-file-vendor-recovery-tree-verified"
        tree_state = "complete-loose-file-tree-with-root-first-stage-and-bin-payload"
        first_stage = "exact-zynq-header-checksum-and-embedded-sd-contract-verified"
        load_contract = "uImage-devicetree.dtb-uramdisk.image.gz-root-contract-verified"
        writer_state = "embedded-triple-boot-copy-and-mirrored-ramdisk-writer-pinned"
        facets = (
            X17ProofFacet("outer_member_identity", "proven", "exact normalized root and bin trees"),
            X17ProofFacet(
                "root_sd_first_stage", "proven", "Zynq header checksum and U-Boot file contract"
            ),
            X17ProofFacet(
                "recovery_ramdisk", "proven", "U-Boot CRC, gzip, ext filesystem, exact writer bytes"
            ),
            X17ProofFacet(
                "vendor_nand_writer", "proven", "three BOOT copies, DTB/kernel, mtd1/mtd4 ramdisk"
            ),
            X17ProofFacet(
                "archive_signature", "missing", "outer ZIP has no authenticated envelope"
            ),
            X17ProofFacet(
                "physical_sd_selector", "missing", "no controller-bound selector witness"
            ),
        )
        blockers = (
            "The outer ZIP is byte-pinned but has no independently authenticated signature envelope.",
            "The physical SD selector and cold-boot sequence are not independently witnessed.",
            "The recovery ramdisk contains destructive NAND logic and grants no execution authority.",
            "The exact vendor files do not prove DCENT_OS payload compatibility or substitution authority.",
        )
        ceiling = "Byte-exact complete vendor loose-file recovery tree and destructive writer map; host materialization only, with no physical boot, removable-media write, vendor execution, or DCENT install proof."
    analysis = X17InnerMediaAnalysis(
        profile.board_target,
        profile.model,
        str(source),
        profile.size_bytes,
        profile.sha256,
        state,
        tree_state,
        first_stage,
        load_contract,
        writer_state,
        tuple(artifacts),
        nested,
        writes,
        facets,
        blockers,
        ceiling,
    )
    return _register_analysis(analysis), files, source, root


def analyze_am2_x17_inner_media(target: str, corpus_root: Path) -> X17InnerMediaAnalysis:
    """Analyze one exact held archive without producing output."""

    return _inspect(target, corpus_root)[0]


def _output_allowed(path: Path) -> None:
    text = str(path).replace("\\", "/").lower()
    if any(part == ".." for part in path.parts):
        raise Am2X17InnerMediaError("output path traversal is refused")
    if text.startswith("/dev/") or text.startswith("/sys/") or text.startswith("/proc/"):
        raise Am2X17InnerMediaError("output must not target a device/virtual filesystem")
    if text.startswith("//./") or text.startswith("//?/"):
        raise Am2X17InnerMediaError("output must not target a Windows device namespace")
    if not path.name or path.name in {".", ".."}:
        raise Am2X17InnerMediaError("output directory name is invalid")


def _lexists(path: Path) -> bool:
    try:
        os.lstat(path)
    except FileNotFoundError:
        return False
    except OSError as exc:
        raise Am2X17InnerMediaError(f"path existence check failed closed: {exc}") from exc
    return True


def _write_exclusive(path: Path, data: bytes) -> tuple[int, ...]:
    before_parent_receipts = _component_receipts(path.parent)
    flags = (
        os.O_RDWR
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    descriptor = os.open(path, flags, 0o600)
    created_locator = None
    completed = False
    try:
        opened = os.fstat(descriptor)
        created_locator = _receipt_locator(_metadata(opened))
        current = os.lstat(path)
        parent_receipts = _component_receipts(path.parent)
        before_parent_locator = _receipt_locator(before_parent_receipts[-1])
        opened_parent_locator = _receipt_locator(parent_receipts[-1])
        if (
            not stat.S_ISREG(opened.st_mode)
            or _is_reparse(opened)
            or getattr(opened, "st_nlink", 1) != 1
            or _metadata(opened)[:6] + _metadata(opened)[7:]
            != _metadata(current)[:6] + _metadata(current)[7:]
            or parent_receipts[:-1] != before_parent_receipts[:-1]
            or opened_parent_locator != before_parent_locator
        ):
            raise Am2X17InnerMediaError("exclusive output identity could not be retained")
        offset = 0
        while offset < len(data):
            written = os.write(descriptor, data[offset : offset + 1024 * 1024])
            if written <= 0:
                raise Am2X17InnerMediaError("short host artifact write")
            offset += written
        os.fsync(descriptor)
        os.lseek(descriptor, 0, os.SEEK_SET)
        digest = hashlib.sha256()
        count = 0
        while True:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
            count += len(chunk)
        if count != len(data) or digest.hexdigest() != _sha256(data):
            raise Am2X17InnerMediaError("host artifact readback mismatch")
        final = os.fstat(descriptor)
        current = os.lstat(path)
        if (
            not stat.S_ISREG(final.st_mode)
            or _is_reparse(final)
            or final.st_nlink != 1
            or _metadata(final)[:6] + _metadata(final)[7:]
            != _metadata(current)[:6] + _metadata(current)[7:]
            or _component_receipts(path.parent) != parent_receipts
        ):
            raise Am2X17InnerMediaError("host artifact identity changed during write")
        completed = True
        return _metadata(current)
    finally:
        try:
            os.close(descriptor)
        finally:
            if not completed and created_locator is not None:
                try:
                    failed = os.lstat(path)
                    if (
                        stat.S_ISREG(failed.st_mode)
                        and _receipt_locator(_metadata(failed)) == created_locator
                    ):
                        os.unlink(path)
                except OSError:
                    pass


def _remove_exact_paths(
    files: list[tuple[Path, tuple[int, ...]]],
    directories: list[tuple[Path, tuple[int, ...]]],
) -> None:
    for path, expected in reversed(files):
        try:
            current = os.lstat(path)
            if stat.S_ISREG(current.st_mode) and _receipt_locator(
                _metadata(current)
            ) == _receipt_locator(expected):
                os.unlink(path)
        except OSError:
            pass
    for path, expected in reversed(directories):
        try:
            current = os.lstat(path)
            if stat.S_ISDIR(current.st_mode) and _receipt_locator(_metadata(current)) == expected:
                os.rmdir(path)
        except OSError:
            pass


def _verify_materialized_files(
    output_root: Path,
    files: dict[str, bytes],
    manifest_bytes: bytes,
) -> None:
    media = output_root / "media"
    for relative, expected in files.items():
        path = media.joinpath(*PurePosixPath(relative).parts)
        _snapshot_exact_regular_file(
            path,
            len(expected),
            _sha256(expected),
            MAX_MEMBER_BYTES,
            f"materialized member {relative}",
        )
    _snapshot_exact_regular_file(
        output_root / "manifest.json",
        len(manifest_bytes),
        _sha256(manifest_bytes),
        1024 * 1024,
        "materialized manifest",
    )


def _verify_written_receipts(files: list[tuple[Path, tuple[int, ...]]]) -> None:
    for path, expected in files:
        receipts = _component_receipts(path)
        current = receipts[-1]
        if not stat.S_ISREG(current[2]) or current[3] != 1 or current != expected:
            raise Am2X17InnerMediaError("materialized file metadata changed after readback")


def _json_text(value) -> str:
    if type(value) is str:
        escaped = []
        for character in value:
            codepoint = ord(character)
            if character == '"':
                escaped.append('\\"')
            elif character == "\\":
                escaped.append("\\\\")
            elif character == "\b":
                escaped.append("\\b")
            elif character == "\f":
                escaped.append("\\f")
            elif character == "\n":
                escaped.append("\\n")
            elif character == "\r":
                escaped.append("\\r")
            elif character == "\t":
                escaped.append("\\t")
            elif codepoint < 0x20:
                escaped.append(f"\\u{codepoint:04x}")
            else:
                escaped.append(character)
        return '"' + "".join(escaped) + '"'
    if type(value) is bool:
        return "true" if value else "false"
    if type(value) is int:
        return str(value)
    if value is None:
        return "null"
    if type(value) in {list, tuple}:
        return "[" + ",".join(_json_text(item) for item in value) + "]"
    if type(value) is dict:
        if any(type(key) is not str for key in value):
            raise Am2X17InnerMediaError("manifest contains a non-string object key")
        return (
            "{"
            + ",".join(_json_text(key) + ":" + _json_text(value[key]) for key in sorted(value))
            + "}"
        )
    raise Am2X17InnerMediaError("manifest contains an unsupported value type")


def prepare_am2_x17_host_artifact(
    target: str,
    corpus_root: Path,
    output_directory: Path,
    *,
    execute: bool = False,
) -> X17HostArtifactResult:
    """Plan or materialize an exact host directory; never touch removable media."""

    if type(execute) is not bool:
        raise Am2X17InnerMediaError("execute must be a plain boolean")
    if type(output_directory) not in {str, type(Path())}:
        raise Am2X17InnerMediaError("output directory must be a plain string or Path")
    analysis, files, source, _ = _inspect(target, corpus_root)
    output = Path(output_directory)
    if not execute:
        result = X17HostArtifactResult(
            analysis,
            "plan-ready-no-output",
            str(output),
            False,
            "Exact source verified; no output path was contacted and no files were created.",
        )
        return _register_result(result, False)
    _output_allowed(output)
    try:
        parent = output.parent if output.parent.is_absolute() else Path(os.getcwd()) / output.parent
        parent_receipts = _component_receipts(parent)
    except OSError as exc:
        raise Am2X17InnerMediaError(f"cannot resolve output parent: {exc}") from exc
    if not stat.S_ISDIR(parent_receipts[-1][2]):
        raise Am2X17InnerMediaError("output parent must be a real directory")
    output = parent / output.name
    if _lexists(output):
        raise Am2X17InnerMediaError("output directory must not already exist")
    if output == source or source in output.parents:
        raise Am2X17InnerMediaError("output must not alias or contain the held source")

    try:
        os.mkdir(output, 0o700)
    except FileExistsError as exc:
        raise Am2X17InnerMediaError("output directory must not already exist") from exc
    except OSError as exc:
        raise Am2X17InnerMediaError(f"cannot create output directory safely: {exc}") from exc
    stage = output
    stage_parent_receipts = _component_receipts(parent)
    if stage_parent_receipts[:-1] != parent_receipts[:-1] or _directory_locator(
        stage_parent_receipts[-1]
    ) != _directory_locator(parent_receipts[-1]):
        raise Am2X17InnerMediaError("output parent changed while creating output directory")
    parent_receipts = stage_parent_receipts
    stage_receipts = _component_receipts(stage)
    created_files: list[tuple[Path, tuple[int, ...]]] = []
    created_directories = [(stage, _receipt_locator(stage_receipts[-1]))]
    published = False
    try:
        media = stage / "media"
        os.mkdir(media, 0o700)
        created_directories.append((media, _receipt_locator(_component_receipts(media)[-1])))
        for relative, data in files.items():
            parts = PurePosixPath(relative).parts
            current = media
            for part in parts[:-1]:
                current = current / part
                if not _lexists(current):
                    os.mkdir(current, 0o700)
                    created_directories.append(
                        (current, _receipt_locator(_component_receipts(current)[-1]))
                    )
                elif not stat.S_ISDIR(_component_receipts(current)[-1][2]):
                    raise Am2X17InnerMediaError("host artifact parent is not a directory")
            destination = current / parts[-1]
            created_files.append((destination, _write_exclusive(destination, data)))
        manifest = {
            "schema": MANIFEST_SCHEMA,
            "board_target": analysis.board_target,
            "model": analysis.model,
            "archive_path": analysis.archive_path,
            "archive_size_bytes": analysis.archive_size_bytes,
            "archive_sha256": analysis.archive_sha256,
            "proof_stage": "host_artifact_generated",
            "proof_scope": analysis.proof_scope,
            "vendor_tree_state": analysis.vendor_tree_state,
            "media_subdirectory": "media",
            "files": [
                {
                    "path": item.path,
                    "size_bytes": item.size_bytes,
                    "sha256": item.sha256,
                    "role": item.role,
                    "format_state": item.format_state,
                }
                for item in analysis.artifacts
            ],
            "host_artifact_materialization_authorized": True,
            "external_media_write_authorized": False,
            "operator_boot_authorized": False,
            "vendor_storage_write_authorized": False,
            "dcent_payload_substitution_authorized": False,
            "dcent_install_authorized": False,
            "persistent_install_authorized": False,
            "cold_boot_witnessed": False,
            "device_contact": "none",
            "network_contact": "none",
        }
        manifest_bytes = (_json_text(manifest) + "\n").encode("utf-8")
        manifest_path = stage / "manifest.json"
        created_files.append((manifest_path, _write_exclusive(manifest_path, manifest_bytes)))
        _verify_materialized_files(stage, files, manifest_bytes)
        _verify_written_receipts(created_files)
        current_stage_receipts = _component_receipts(stage)
        # Directory identity, not file identity: on POSIX the stage directory's
        # st_nlink legitimately increments for every subdirectory created inside
        # it (media/ below), so the stage compare must use _directory_locator --
        # exactly like the equivalent parent-directory check above -- or every
        # execute=True materialization fails with "output directory identity
        # changed" on Linux. _receipt_locator (which pins st_nlink) stays the
        # right predicate for regular files, where nlink!=1 means a hard link.
        if current_stage_receipts[:-1] != stage_receipts[:-1] or _directory_locator(
            current_stage_receipts[-1]
        ) != _directory_locator(stage_receipts[-1]):
            raise Am2X17InnerMediaError("output directory identity changed")
        if _component_receipts(parent) != parent_receipts:
            raise Am2X17InnerMediaError("output parent changed during materialization")
        published = True
    finally:
        if not published:
            _remove_exact_paths(created_files, created_directories)
    result = X17HostArtifactResult(
        analysis,
        "host-artifact-generated-readback-verified",
        str(output),
        True,
        "Exact vendor host files and a non-authorizing manifest were created; no media or device was contacted.",
    )
    return _register_result(result, True)


def _make_private_api(
    profile_rows,
    plus_capsule_rows,
    fixed_rows,
    variable_rows,
    write_rows,
    e_write_rows,
    writer_state_rows,
    *,
    function_type,
    builtins_mapping,
    profile_type,
    member_type,
    proof_facet_type,
    storage_write_type,
    artifact_type,
    nested_type,
    analysis_type,
    result_type,
    object_new,
    set_frozen,
    weakref_ref,
):
    """Detach canonical admission state and helper code from public module aliases."""

    def frozen_constructor(instance_type, field_names):
        def construct(*args, **kwargs):
            if args:
                if kwargs or len(args) != len(field_names):
                    raise TypeError("private receipt constructor arguments are not exact")
                values = zip(field_names, args)
            else:
                if set(kwargs) != set(field_names):
                    raise TypeError("private receipt constructor fields are not exact")
                values = ((name, kwargs[name]) for name in field_names)
            instance = object_new(instance_type)
            for name, value in values:
                set_frozen(instance, name, value)
            return instance

        return construct

    member_construct = frozen_constructor(member_type, ("path", "size_bytes", "sha256", "role"))
    profile_construct = frozen_constructor(
        profile_type,
        (
            "board_target",
            "model",
            "relative_path",
            "size_bytes",
            "sha256",
            "prefix_mode",
            "members",
            "capsule_member",
            "complete_vendor_tree",
            "recovery_script_sha256",
            "recovery_script_bytes",
            "recovery_ramdisk_uncompressed_sha256",
            "held_root_relative_path",
        ),
    )
    proof_construct = frozen_constructor(proof_facet_type, ("name", "state", "evidence"))
    write_construct = frozen_constructor(
        storage_write_type,
        ("device", "offset", "erase_blocks", "payload", "condition", "source"),
    )
    artifact_construct = frozen_constructor(
        artifact_type,
        ("path", "size_bytes", "sha256", "role", "format_state"),
    )
    nested_fields = (
        "capsule_member",
        "capsule_sha256",
        "signer_pem_sha256",
        "signer_spki_sha256",
        "signer_key_bits",
        "held_root_path",
        "held_root_pem_sha256",
        "held_root_spki_sha256",
        "signature_scheme",
        "cert_signature_state",
        "bootstrap_signature_state",
        "payload_signature_state",
        "external_trust_state",
        "writer_sha256",
        "writer_state",
        "inner_artifacts",
    )
    nested_construct = frozen_constructor(nested_type, nested_fields)
    analysis_fields = (
        "board_target",
        "model",
        "archive_path",
        "archive_size_bytes",
        "archive_sha256",
        "state",
        "vendor_tree_state",
        "first_stage_state",
        "sd_load_contract_state",
        "recovery_writer_state",
        "artifacts",
        "nested_capsule",
        "storage_writes",
        "proof_facets",
        "blockers",
        "proof_ceiling",
    )
    analysis_construct = frozen_constructor(analysis_type, analysis_fields)
    result_fields = ("analysis", "state", "output_directory", "executed", "message")
    result_construct = frozen_constructor(result_type, result_fields)

    private_profiles = {}
    for key, row in profile_rows:
        members = tuple(member_construct(*member) for member in row[6])
        private_profiles[key] = profile_construct(*row[:6], members, *row[7:])
    private_plus_capsule = {name: (size, digest) for name, size, digest in plus_capsule_rows}
    private_fixed = {
        target: {name: (size, digest, role) for name, size, digest, role in rows}
        for target, rows in fixed_rows
    }
    private_variables = {
        target: {name: (size, digest) for name, size, digest in rows}
        for target, rows in variable_rows
    }
    private_writes = {
        target: tuple(write_construct(*row) for row in rows) for target, rows in write_rows
    }
    private_e_writes = tuple(write_construct(*row) for row in e_write_rows)
    private_writer_states = dict(writer_state_rows)

    canonical_field_rows = {
        member_type: ("member", ("path", "size_bytes", "sha256", "role")),
        proof_facet_type: ("facet", ("name", "state", "evidence")),
        storage_write_type: (
            "write",
            ("device", "offset", "erase_blocks", "payload", "condition", "source"),
        ),
        artifact_type: (
            "artifact",
            ("path", "size_bytes", "sha256", "role", "format_state"),
        ),
        nested_type: ("nested", nested_fields),
        analysis_type: ("analysis", analysis_fields),
        result_type: ("result", result_fields),
    }
    type_fn = type
    id_fn = id
    getattr_fn = getattr
    tuple_fn = tuple
    caught_exception = Exception
    primitive_types = (type(None), bool, int, str, bytes)
    analysis_registry = {}
    result_registry = {}

    def canonical(value):
        value_type = type_fn(value)
        if value_type in primitive_types:
            return value_type.__name__, value
        if value_type is tuple:
            return "tuple", tuple_fn(canonical(item) for item in value)
        contract = canonical_field_rows.get(value_type)
        if contract is None:
            return "unsupported", value_type.__module__, value_type.__qualname__
        tag, names = contract
        return tag, tuple_fn((name, canonical(getattr_fn(value, name))) for name in names)

    def render(value):
        value_type = type_fn(value)
        if value_type in primitive_types:
            return value
        if value_type is tuple:
            return tuple_fn(render(item) for item in value)
        contract = canonical_field_rows.get(value_type)
        if contract is None:
            return None
        _, names = contract
        return {name: render(getattr_fn(value, name)) for name in names}

    def register_analysis(instance):
        key = id_fn(instance)
        reference = weakref_ref(
            instance, lambda _reference, key=key: analysis_registry.pop(key, None)
        )
        analysis_registry[key] = reference, canonical(instance)
        return instance

    def analysis_valid(instance):
        entry = analysis_registry.get(id_fn(instance))
        if entry is None or entry[0]() is not instance:
            return False
        try:
            return canonical(instance) == entry[1]
        except caught_exception:
            return False

    def register_result(instance, written):
        key = id_fn(instance)
        reference = weakref_ref(
            instance, lambda _reference, key=key: result_registry.pop(key, None)
        )
        result_registry[key] = reference, canonical(instance), written
        return instance

    def result_state(instance):
        entry = result_registry.get(id_fn(instance))
        if entry is None or entry[0]() is not instance:
            return False, False
        try:
            valid = canonical(instance) == entry[1] and analysis_valid(instance.analysis)
        except caught_exception:
            return False, False
        return valid, valid and entry[2]

    def false_property(_instance):
        return False

    def none_property(_instance):
        return "none"

    def analysis_scope(instance):
        return "exact-held-x17-inner-host-analysis" if analysis_valid(instance) else "unverified"

    def result_valid(instance):
        return result_state(instance)[0]

    def result_written(instance):
        return result_state(instance)[1]

    def analysis_to_dict(instance):
        payload = render(instance)
        valid = analysis_valid(instance)
        payload.update(
            {
                "receipt_verified": valid,
                "archive_identity_verified": valid,
                "inner_members_verified": valid,
                "host_artifact_materialization_authorized": valid,
                "external_media_write_authorized": False,
                "operator_boot_authorized": False,
                "vendor_storage_write_authorized": False,
                "dcent_payload_substitution_authorized": False,
                "dcent_install_authorized": False,
                "persistent_install_authorized": False,
                "cold_boot_witnessed": False,
                "device_contact": "none",
                "network_contact": "none",
                "execution_state": "not_started",
                "proof_scope": analysis_scope(instance),
            }
        )
        return payload

    def result_to_dict(instance):
        payload = render(instance)
        payload["analysis"] = (
            analysis_to_dict(instance.analysis)
            if type_fn(instance.analysis) is analysis_type
            else {"receipt_verified": False}
        )
        valid, written = result_state(instance)
        payload.update(
            {
                "receipt_verified": valid,
                "host_artifact_written_verified": written,
                "external_media_write_authorized": False,
                "operator_boot_authorized": False,
                "vendor_storage_write_authorized": False,
                "dcent_payload_substitution_authorized": False,
                "dcent_install_authorized": False,
                "persistent_install_authorized": False,
                "cold_boot_witnessed": False,
                "device_contact": "none",
                "network_contact": "none",
            }
        )
        return payload

    def analysis_to_dict_accessor(instance):
        return lambda: analysis_to_dict(instance)

    def result_to_dict_accessor(instance):
        return lambda: result_to_dict(instance)

    analysis_type.receipt_verified = property(analysis_valid)
    analysis_type.archive_identity_verified = property(analysis_valid)
    analysis_type.inner_members_verified = property(analysis_valid)
    analysis_type.host_artifact_materialization_authorized = property(analysis_valid)
    analysis_type.external_media_write_authorized = property(false_property)
    analysis_type.operator_boot_authorized = property(false_property)
    analysis_type.vendor_storage_write_authorized = property(false_property)
    analysis_type.dcent_payload_substitution_authorized = property(false_property)
    analysis_type.dcent_install_authorized = property(false_property)
    analysis_type.persistent_install_authorized = property(false_property)
    analysis_type.cold_boot_witnessed = property(false_property)
    analysis_type.device_contact = property(none_property)
    analysis_type.network_contact = property(none_property)
    analysis_type.execution_state = property(lambda _instance: "not_started")
    analysis_type.proof_scope = property(analysis_scope)
    analysis_type.to_dict = property(analysis_to_dict_accessor)
    result_type.receipt_verified = property(result_valid)
    result_type.host_artifact_written_verified = property(result_written)
    result_type.external_media_write_authorized = property(false_property)
    result_type.operator_boot_authorized = property(false_property)
    result_type.vendor_storage_write_authorized = property(false_property)
    result_type.dcent_payload_substitution_authorized = property(false_property)
    result_type.dcent_install_authorized = property(false_property)
    result_type.persistent_install_authorized = property(false_property)
    result_type.cold_boot_witnessed = property(false_property)
    result_type.device_contact = property(none_property)
    result_type.network_contact = property(none_property)
    result_type.to_dict = property(result_to_dict_accessor)

    private_os = SimpleNamespace(
        O_RDONLY=os.O_RDONLY,
        O_RDWR=os.O_RDWR,
        O_CREAT=os.O_CREAT,
        O_EXCL=os.O_EXCL,
        O_BINARY=getattr(os, "O_BINARY", 0),
        O_CLOEXEC=getattr(os, "O_CLOEXEC", 0),
        O_NOFOLLOW=getattr(os, "O_NOFOLLOW", 0),
        SEEK_SET=os.SEEK_SET,
        getcwd=os.getcwd,
        lstat=os.lstat,
        open=os.open,
        read=os.read,
        write=os.write,
        fstat=os.fstat,
        fsync=os.fsync,
        lseek=os.lseek,
        close=os.close,
        mkdir=os.mkdir,
        rmdir=os.rmdir,
        unlink=os.unlink,
    )
    private_globals = {
        "__builtins__": builtins_mapping,
        "Am2X17InnerMediaError": Am2X17InnerMediaError,
        "X17MemberPin": member_construct,
        "X17ProofFacet": proof_construct,
        "X17StorageWrite": write_construct,
        "X17Artifact": artifact_construct,
        "X17NestedCapsule": nested_construct,
        "X17InnerMediaAnalysis": analysis_construct,
        "X17HostArtifactResult": result_construct,
        "_Profile": profile_construct,
        "_register_analysis": register_analysis,
        "_register_result": register_result,
        "X17_PROFILES": private_profiles,
        "_PLUS_CAPSULE_MEMBERS": private_plus_capsule,
        "_SIGNED_FW_FIXED_PROFILES": private_fixed,
        "_SIGNED_CAPSULE_VARIABLES": private_variables,
        "_SIGNED_WRITES": private_writes,
        "_E_WRITES": private_e_writes,
        "_SIGNED_WRITER_STATES": private_writer_states,
        "MAX_ARCHIVE_BYTES": MAX_ARCHIVE_BYTES,
        "MAX_ARCHIVE_MEMBERS": MAX_ARCHIVE_MEMBERS,
        "MAX_MEMBER_BYTES": MAX_MEMBER_BYTES,
        "MAX_DECLARED_BYTES": MAX_DECLARED_BYTES,
        "MAX_NESTED_MEMBERS": MAX_NESTED_MEMBERS,
        "MAX_RAMDISK_BYTES": MAX_RAMDISK_BYTES,
        "MANIFEST_SCHEMA": MANIFEST_SCHEMA,
        "InvalidSignature": InvalidSignature,
        "Path": Path,
        "PurePosixPath": PurePosixPath,
        "binascii": SimpleNamespace(crc32=binascii.crc32),
        "gzip": SimpleNamespace(decompress=gzip.decompress),
        "hashlib": SimpleNamespace(sha256=hashlib.sha256),
        "io": SimpleNamespace(BytesIO=io.BytesIO),
        "os": private_os,
        "stat": SimpleNamespace(
            S_IFMT=stat.S_IFMT,
            S_IFLNK=stat.S_IFLNK,
            S_IFREG=stat.S_IFREG,
            S_IFDIR=stat.S_IFDIR,
            S_ISDIR=stat.S_ISDIR,
            S_ISLNK=stat.S_ISLNK,
            S_ISREG=stat.S_ISREG,
        ),
        "struct": SimpleNamespace(
            error=struct.error,
            unpack=struct.unpack,
            unpack_from=struct.unpack_from,
        ),
        "tarfile": SimpleNamespace(open=tarfile.open, TarError=tarfile.TarError),
        "zipfile": SimpleNamespace(ZipFile=zipfile.ZipFile, BadZipFile=zipfile.BadZipFile),
        "hashes": SimpleNamespace(SHA256=hashes.SHA256),
        "serialization": SimpleNamespace(
            load_pem_public_key=serialization.load_pem_public_key,
            Encoding=serialization.Encoding,
            PublicFormat=serialization.PublicFormat,
        ),
        "padding": SimpleNamespace(PKCS1v15=padding.PKCS1v15),
        "rsa": SimpleNamespace(RSAPublicKey=rsa.RSAPublicKey),
    }

    helper_names = (
        "x17_inner_media_profiles",
        "_sha256",
        "_is_reparse",
        "_metadata",
        "_component_paths",
        "_receipt_locator",
        "_directory_locator",
        "_component_receipts",
        "_safe_path",
        "_profile",
        "_resolve_source",
        "_snapshot_exact_regular_file",
        "_normalized_zip_members",
        "_exact_tar",
        "_validate_uboot",
        "_validate_zynq_boot",
        "_validate_dtb",
        "_embedded_script",
        "_validate_recovery_ramdisk",
        "_artifact_format",
        "_verify_signature",
        "_nested_capsule",
        "_inspect",
        "analyze_am2_x17_inner_media",
        "_output_allowed",
        "_lexists",
        "_write_exclusive",
        "_remove_exact_paths",
        "_verify_materialized_files",
        "_verify_written_receipts",
        "_json_text",
        "prepare_am2_x17_host_artifact",
    )
    original_globals = globals()
    for name in helper_names:
        function = original_globals[name]
        clone = function_type(
            function.__code__,
            private_globals,
            function.__name__,
            tuple(function.__defaults__ or ()),
            function.__closure__,
        )
        clone.__kwdefaults__ = dict(function.__kwdefaults__ or {})
        private_globals[name] = clone
    private_profiles_fn = private_globals["x17_inner_media_profiles"]
    private_analyze = private_globals["analyze_am2_x17_inner_media"]
    private_prepare = private_globals["prepare_am2_x17_host_artifact"]

    def profiles_api():
        """Return exact evidence-profile identifiers without filesystem contact."""

        return private_profiles_fn()

    def analyze_api(target, corpus_root):
        """Analyze one exact held archive without producing output."""

        return private_analyze(target, corpus_root)

    def prepare_api(target, corpus_root, output_directory, *, execute=False):
        """Plan or materialize an exact host directory; never touch removable media."""

        return private_prepare(
            target,
            corpus_root,
            output_directory,
            execute=execute,
        )

    profiles_api.__name__ = "x17_inner_media_profiles"
    analyze_api.__name__ = "analyze_am2_x17_inner_media"
    prepare_api.__name__ = "prepare_am2_x17_host_artifact"
    return profiles_api, analyze_api, prepare_api


_PRIVATE_APIS = _make_private_api(
    _PRIVATE_PROFILE_ROWS,
    _PRIVATE_PLUS_CAPSULE_ROWS,
    _PRIVATE_FIXED_ROWS,
    _PRIVATE_VARIABLE_ROWS,
    _PRIVATE_WRITE_ROWS,
    _PRIVATE_E_WRITE_ROWS,
    _PRIVATE_WRITER_STATE_ROWS,
    function_type=FunctionType,
    builtins_mapping=dict(vars(builtins)),
    profile_type=_Profile,
    member_type=X17MemberPin,
    proof_facet_type=X17ProofFacet,
    storage_write_type=X17StorageWrite,
    artifact_type=X17Artifact,
    nested_type=X17NestedCapsule,
    analysis_type=X17InnerMediaAnalysis,
    result_type=X17HostArtifactResult,
    object_new=object.__new__,
    set_frozen=object.__setattr__,
    weakref_ref=weakref.ref,
)
globals()["x17_inner_media_profiles"] = _PRIVATE_APIS[0]
globals()["analyze_am2_x17_inner_media"] = _PRIVATE_APIS[1]
globals()["prepare_am2_x17_host_artifact"] = _PRIVATE_APIS[2]
_PRIVATE_APIS = None
_PRIVATE_PROFILE_ROWS = None
_PRIVATE_PLUS_CAPSULE_ROWS = None
_PRIVATE_FIXED_ROWS = None
_PRIVATE_VARIABLE_ROWS = None
_PRIVATE_WRITE_ROWS = None
_PRIVATE_E_WRITE_ROWS = None
_PRIVATE_WRITER_STATE_ROWS = None
_make_private_api = None
