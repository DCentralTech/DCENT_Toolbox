# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Deterministic, read-only evidence manifest for held signed Bitmain tarballs.

The exact held corpus consists of legacy ``cert.pem``/``fw.tar.gz`` envelopes
which were intentionally outside the BMU manifest.  This module validates the
outer and nested tar structures in memory, pins their bytes, and delegates the
RSA envelope verdict to the canonical AM2 vendor-capsule analyzer.

This is not an archive extractor or an execution surface.  It never writes an
output file, contacts a device or network, exposes a writer contract,
substitutes a payload, or grants install/recovery/BoardDesc authority.  The
module entry point emits canonical JSON to stdout only.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import struct
import sys
import tarfile
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple, Union
import zlib

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from dcent_toolbox.core.am2_vendor_capsule import (
    Am2CapsuleError,
    analyze_am2_vendor_capsule,
)

__all__ = [
    "HeldBitmainSignedTarManifestError",
    "EmbeddedRootPin",
    "RootEvidencePin",
    "SignedTarProfile",
    "build_held_bitmain_signed_tar_corpus_manifest",
    "inspect_signed_tar",
    "render_held_bitmain_signed_tar_corpus_manifest",
]

SCHEMA_VERSION = 1
MAX_OUTER_BYTES = 64 * 1024 * 1024
MAX_MEMBER_BYTES = 64 * 1024 * 1024
MAX_DECLARED_BYTES = 128 * 1024 * 1024
MAX_TAR_UNCOMPRESSED_BYTES = 160 * 1024 * 1024
MAX_MEMBERS = 128
MAX_RAW_TAR_HEADERS = 512
MAX_MEMBER_NAME_BYTES = 512
MAX_MEMBER_PATH_PARTS = 32
MAX_TEXT_BYTES = 128
MAX_RAMDISK_UNCOMPRESSED_BYTES = 128 * 1024 * 1024
UBOOT_HEADER_BYTES = 64
UBOOT_MAGIC = 0x27051956


class HeldBitmainSignedTarManifestError(ValueError):
    """A held signed-tar artifact could not be represented safely."""


@dataclass(frozen=True)
class RootEvidencePin:
    root_id: str
    relative_path: str
    size_bytes: int
    sha256: str
    spki_sha256: str
    provenance: str


@dataclass(frozen=True)
class EmbeddedRootPin:
    root_id: str
    nested_member: str
    uncompressed_size_bytes: int
    uncompressed_offset: int
    size_bytes: int
    sha256: str
    spki_sha256: str


@dataclass(frozen=True)
class SignedTarProfile:
    filename: str
    model_claim: str
    release_timestamp_claim: str
    filename_suffix_claim: str
    outer_size_bytes: int
    outer_sha256: str
    nested_size_bytes: int
    nested_sha256: str
    outer_version: str
    nested_version: Optional[str]
    outer_members: Tuple[str, ...]
    nested_members: Tuple[str, ...]
    root_id: Optional[str]


_COMMON_OUTER = (
    "cert.pem",
    "cert.pem.sig",
    "fw.tar.gz",
    "fw.tar.gz.sig",
    "runme.sh",
    "runme.sh.sig",
    "version_number",
)
_COMMON_NESTED = (
    "BOOT.bin",
    "md5_info",
    "runme.sh",
    "uImage",
    "uramdisk.image.gz",
)
_COMMON_NESTED_VERSIONED = (
    "BOOT.bin",
    "md5_info",
    "runme.sh",
    "uImage",
    "uramdisk.image.gz",
    "version",
)
_COMMON_NESTED_DTB_VERSIONED = (
    "BOOT.bin",
    "devicetree.dtb",
    "md5_info",
    "runme.sh",
    "uImage",
    "uramdisk.image.gz",
    "version",
)

ROOT_EVIDENCE_PINS: Dict[str, RootEvidencePin] = {
    "legacy-s9-stock-root": RootEvidencePin(
        root_id="legacy-s9-stock-root",
        relative_path=(
            "research/extractions/_re_walk/antminer-stock/s9i/"
            "sd-recovery-stock/bin/angstrom_rootfs.jffs2.out/ubi/1111531575/"
            "rootfs/etc/bitmain-pub.pem"
        ),
        size_bytes=800,
        sha256="a5dc40a2a342dad847e616ba4f823cea388a87a6b1ee75c907cb050f7b29eb63",
        spki_sha256="5943fac1e53660807f4ff751357bfba6ac6c8519d039ad34bd70fded64d6fa1d",
        provenance=(
            "held Bitmain S9i stock SD-recovery rootfs artifact; local signature "
            "evidence, not an independently anchored production trust decision"
        ),
    ),
    "s17plus-third-party-carried-root": RootEvidencePin(
        root_id="s17plus-third-party-carried-root",
        relative_path=(
            "research/extractions/re-armada/S17plus-2.0.4-vnish/fw/"
            "rootfs/_ext/etc/bitmain-pub.pem"
        ),
        size_bytes=800,
        sha256="c3a073d60cd5ef3699a82677467b88af2e7bc6dbb11b7da223dafeef5b8d03d7",
        spki_sha256="7945030aecb6ae940201bdafe294e96fd8a6cc9d29d7d6480d6785f043610137",
        provenance=(
            "held third-party S17+ image rootfs member labelled bitmain-pub.pem; "
            "validates these bytes but is not independent vendor-root provenance"
        ),
    ),
    "s17-third-party-carried-root": RootEvidencePin(
        root_id="s17-third-party-carried-root",
        relative_path=(
            "research/extractions/re-armada/S17_S17Pro-2.0.4-vnish/fw/"
            "rootfs/_ext/etc/bitmain-pub.pem"
        ),
        size_bytes=800,
        sha256="76cac67878d9969979cb88b90cdb3b912d0b9965f3ab0e434d99da8f2a3959f2",
        spki_sha256="ff62b7f0f3697747cb53e71f8f56d08cf4c25904ca27d06066f2bb18c86b7a2c",
        provenance=(
            "held third-party S17/S17 Pro image rootfs member labelled "
            "bitmain-pub.pem; validates these bytes but is not independent "
            "vendor-root provenance"
        ),
    ),
}

# These four roots are held only inside the payload whose chain they validate.
# They prove cryptographic self-consistency, not an externally anchored root.
EMBEDDED_ROOT_PINS: Dict[str, EmbeddedRootPin] = {
    "Antminer-S17e-user-OM-202004221119-sig_5818.tar.gz": EmbeddedRootPin(
        root_id="s17e-payload-contained-root",
        nested_member="uramdisk.image.gz",
        uncompressed_size_bytes=104857600,
        uncompressed_offset=42786816,
        size_bytes=800,
        sha256="ae72dbaacd2bb43e697f9bd0eacc18c4caf8781b9be382f99d23d068f67700b6",
        spki_sha256="bf0c92f302d0bf1886c3bd213a449f9a7bcdd9abd815bb0df2f2e90b672c720b",
    ),
    "Antminer-T17+-user-OM-202006021011-sig_5967.tar.gz": EmbeddedRootPin(
        root_id="t17plus-payload-contained-root",
        nested_member="uramdisk.image.gz",
        uncompressed_size_bytes=104857600,
        uncompressed_offset=42785792,
        size_bytes=800,
        sha256="efe62aa89dad1c90e33b5fd83eae56b7b81505c2aaabbec4225f89603d248a4b",
        spki_sha256="f96149adead217f2f09bcc928cbf3e50dcefc91b6772c9e602e3b25581f28bcb",
    ),
    "Antminer-T17-user-OM-202004231629-sig_5828.tar.gz": EmbeddedRootPin(
        root_id="t17-payload-contained-root",
        nested_member="uramdisk.image.gz",
        uncompressed_size_bytes=104857600,
        uncompressed_offset=42785792,
        size_bytes=800,
        sha256="ab427e13eec59556c911944f18aec14c5a985ea7a3c3fc13454b3d41ce14156d",
        spki_sha256="d9bef5ea31c6928b9810dbf1c2a9f2a5aab523f636d31b3ee9c67dc8af1e131a",
    ),
    "Antminer-T17e-user-OM-202004221121-sig_5820.tar.gz": EmbeddedRootPin(
        root_id="t17e-payload-contained-root",
        nested_member="uramdisk.image.gz",
        uncompressed_size_bytes=104857600,
        uncompressed_offset=93047808,
        size_bytes=800,
        sha256="a700396e7cda3cc238c42e33c9ae96cfcc4aed295c697b28f4c17ca485a76205",
        spki_sha256="443f8a7828aa72af9b210390a5f77e442cc599cee498b79043bc5d531b051f4c",
    ),
}


def _profile(
    filename: str,
    model: str,
    timestamp: str,
    suffix: str,
    outer_size: int,
    outer_sha: str,
    nested_size: int,
    nested_sha: str,
    outer_version: str,
    nested_version: Optional[str],
    nested_members: Tuple[str, ...],
    root_id: Optional[str],
    *,
    outer_members: Tuple[str, ...] = _COMMON_OUTER,
) -> SignedTarProfile:
    return SignedTarProfile(
        filename,
        model,
        timestamp,
        suffix,
        outer_size,
        outer_sha,
        nested_size,
        nested_sha,
        outer_version,
        nested_version,
        outer_members,
        nested_members,
        root_id,
    )


HELD_PROFILES: Dict[str, SignedTarProfile] = {
    item.filename: item
    for item in (
        _profile(
            "Antminer-L3+-201907101440-384M.tar.gz",
            "Antminer L3+",
            "201907101440",
            "384M",
            12018360,
            "5b3fbe1132f050d770f25f91a97312b098496aba856f76e52c336c69c31953c1",
            12013634,
            "b7cce212d4472a2dc45c89e580b683e28bd78c2978f3ab30328baad210c69eea",
            "V1.0.41",
            "2693",
            ("am335x-boneblack-bitmainer.dtb", "initramfs.bin.SD", "runme.sh", "version"),
            "legacy-s9-stock-root",
        ),
        _profile(
            "Antminer-S11-all-user-201908011639-sig.tar.gz",
            "Antminer S11",
            "201908011639",
            "sig",
            42265200,
            "fe790584647df7bf9efef878b4f473a69f6651c55364f44eb94e7d4f1338677e",
            42291782,
            "6161bbcf842e09194fc6b8f8a0792792233995ba0082ccc343c9e39689ba0280",
            "V2.1.25",
            "4000",
            (
                "7007",
                "7007/uramdisk.image.gz",
                "7007/BOOT.bin",
                "7007/devicetree.dtb",
                "runme.sh",
                "ubi_info",
                "version",
                "xilinx",
                "xilinx/BOOT.bin",
                "xilinx/devicetree.dtb",
                "xilinx/angstrom_rootfs.jffs2",
                "xilinx/upgrade-marker.bin",
                "xilinx/uImage",
            ),
            "legacy-s9-stock-root",
            outer_members=(
                "cert.pem",
                "cert.pem.sig",
                "fw.tar.gz",
                "fw.tar.gz.sig",
                "runme.sh",
                "runme.sh.sig",
                "ubi_info",
                "version_number",
            ),
        ),
        _profile(
            "Antminer-S15-user-OM-201912131535-sig_4864.tar.gz",
            "Antminer S15",
            "201912131535",
            "sig_4864",
            24962829,
            "68a1ba8f3597b6775c2d226482e72bcc8095358020cd3bb2c07a8eec886f5e71",
            24967407,
            "3038ed2272ca35f32571e871ca1ca615337167abedbca62261d5049e443629c4",
            "1.92992.0.14",
            None,
            _COMMON_NESTED,
            "legacy-s9-stock-root",
        ),
        _profile(
            "Antminer-S17+-user-OM-202006021031-sig_5968.tar.gz",
            "Antminer S17+",
            "202006021031",
            "sig_5968",
            17466548,
            "3370fa28d28c100055f4cf0bb604f05ee5598497c435417590cc25a5dd5cd995",
            17471912,
            "474436eaf31c4941a6f20255092465087360bc08c54b97cf7805dc8afe7395e8",
            "2.08999.134",
            "5968",
            _COMMON_NESTED_DTB_VERSIONED,
            "s17plus-third-party-carried-root",
        ),
        _profile(
            "Antminer-S17-user-OM-202004271323-sig_5835.tar.gz",
            "Antminer S17",
            "202004271323",
            "sig_5835",
            17269095,
            "6adb73b008443e4bc9fcd97e1d7014d95dac6afcb426fe5febcc4f240a62d6b2",
            17274127,
            "18e045d1a420825501b68c23212bae3526660c9b3f382f2dc65fa5ab3ac0a17f",
            "2.08998.0.40",
            "5835",
            _COMMON_NESTED_VERSIONED,
            "s17-third-party-carried-root",
        ),
        _profile(
            "Antminer-S17e-user-OM-202004221119-sig_5818.tar.gz",
            "Antminer S17e",
            "202004221119",
            "sig_5818",
            17655112,
            "e8a42d0297557ab0c6e8a1035fa6d0b5134ce4266abe0e02e2bf5a215e55591f",
            17660728,
            "4c9ff8ca5ad2ebe1f27d9935ff612d9d7f90f5f5e82a9524ca77af675a6f98d2",
            "2.17997.64",
            "5818",
            _COMMON_NESTED_DTB_VERSIONED,
            None,
        ),
        _profile(
            "Antminer-S17Pro-user-OM-202004271325-sig_5837.tar.gz",
            "Antminer S17 Pro",
            "202004271325",
            "sig_5837",
            17274400,
            "3ff8975af5733b6e53e1c91265403ec9a277069146628869a848b04fb7b9f9cc",
            17278924,
            "489eca444981f11a6e48451f004ea0ba017f46b4ca1dcf0be58d67e17a0b7108",
            "2.08998.0.42",
            "5837",
            _COMMON_NESTED_VERSIONED,
            "s17-third-party-carried-root",
        ),
        _profile(
            "Antminer-T15-user-OM-201912131546-sig_4867.tar.gz",
            "Antminer T15",
            "201912131546",
            "sig_4867",
            23696441,
            "7bd2c1105267be53545ffe5a87e75a6049524caab34cb4af8f14700e79eff7b4",
            23700874,
            "cda8ebaba3d8d1cefcffa7688a59ecede6b309f3f961ea856bdc296ebd662505",
            "1.92992.0.13",
            None,
            _COMMON_NESTED,
            "legacy-s9-stock-root",
        ),
        _profile(
            "Antminer-T17+-user-OM-202006021011-sig_5967.tar.gz",
            "Antminer T17+",
            "202006021011",
            "sig_5967",
            17492026,
            "83ffd139829be5b9c8c8b0a569fcac348ac1855390933c2456bc984d8c02f31d",
            17497489,
            "e6e7abf9d3b781fe8de8c294181e7b5d0604b6ab305facc9bcc0adb2e8993b15",
            "2.09099.156",
            "5967",
            _COMMON_NESTED_DTB_VERSIONED,
            None,
        ),
        _profile(
            "Antminer-T17-user-OM-202004231629-sig_5828.tar.gz",
            "Antminer T17",
            "202004231629",
            "sig_5828",
            17123204,
            "89677e26b8fb4b25cd8b3157b0a73b4df88f10f9994f0e7f8102af9d11f99772",
            17128297,
            "f7728ea240405c86f0c5f0cebdaf1600cd34f767f5c39783436ea3cc4a89faf9",
            "2.09098.0.16",
            "5828",
            _COMMON_NESTED_VERSIONED,
            None,
        ),
        _profile(
            "Antminer-T17e-user-OM-202004221121-sig_5820.tar.gz",
            "Antminer T17e",
            "202004221121",
            "sig_5820",
            17646324,
            "994f9d1e929af94b5affdf340ad53ccb7ebeab007e3fc3ab0ae5902a1b5f9cf7",
            17651715,
            "1e2fdab1c7e4014f6c44b6e57aa9a2df977da41292561a91904c4927a8ef79f2",
            "2.18097.82",
            "5820",
            _COMMON_NESTED_DTB_VERSIONED,
            None,
        ),
    )
}


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _read_bounded(path: Path, limit: int, label: str) -> bytes:
    if path.is_symlink():
        raise HeldBitmainSignedTarManifestError(f"{label} is a filesystem symlink")
    try:
        if not path.is_file():
            raise HeldBitmainSignedTarManifestError(f"{label} is not a regular file")
        size = path.stat().st_size
        if size > limit:
            raise HeldBitmainSignedTarManifestError(f"{label} exceeds {limit} byte safety limit")
        with path.open("rb") as stream:
            data = stream.read(limit + 1)
    except OSError as exc:
        raise HeldBitmainSignedTarManifestError(f"cannot read {label}: {exc}") from exc
    if len(data) != size or len(data) > limit:
        raise HeldBitmainSignedTarManifestError(f"short or unbounded read of {label}")
    return data


def _safe_name(raw_name: str, label: str) -> str:
    if not raw_name or "\\" in raw_name or "\x00" in raw_name:
        raise HeldBitmainSignedTarManifestError(f"{label} has unsafe member name {raw_name!r}")
    path = PurePosixPath(raw_name)
    if (
        path.is_absolute()
        or ".." in path.parts
        or len(path.parts) > MAX_MEMBER_PATH_PARTS
        or (path.parts and ":" in path.parts[0])
        or len(raw_name.encode("utf-8")) > MAX_MEMBER_NAME_BYTES
    ):
        raise HeldBitmainSignedTarManifestError(
            f"{label} has traversal/absolute member {raw_name!r}"
        )
    name = path.as_posix()
    while name.startswith("./"):
        name = name[2:]
    if not name or name == ".":
        raise HeldBitmainSignedTarManifestError(f"{label} has ambiguous member name {raw_name!r}")
    return name


def _tar_octal(field: bytes, label: str) -> int:
    if not field or field[0] & 0x80:
        raise HeldBitmainSignedTarManifestError(f"{label} uses unsupported base-256 tar metadata")
    stripped = field.rstrip(b"\x00 ").lstrip(b" ")
    if not stripped:
        return 0
    if any(character not in b"01234567" for character in stripped):
        raise HeldBitmainSignedTarManifestError(f"{label} has malformed tar size metadata")
    return int(stripped, 8)


def _validate_raw_tar_budget(data: bytes, label: str) -> None:
    """Bound every raw tar body, including hidden PAX/GNU metadata bodies."""

    offset = 0
    raw_headers = 0
    physical_payload_bytes = 0
    zero_blocks = 0
    while offset + 512 <= len(data):
        header = data[offset : offset + 512]
        offset += 512
        if header == b"\x00" * 512:
            zero_blocks += 1
            if zero_blocks == 2:
                if any(data[offset:]):
                    raise HeldBitmainSignedTarManifestError(
                        f"{label} has non-zero data after its end marker"
                    )
                return
            continue
        if zero_blocks:
            raise HeldBitmainSignedTarManifestError(
                f"{label} has an ambiguous single-zero-block gap"
            )
        raw_headers += 1
        if raw_headers > MAX_RAW_TAR_HEADERS:
            raise HeldBitmainSignedTarManifestError(
                f"{label} exceeds {MAX_RAW_TAR_HEADERS} raw-header safety limit"
            )
        size = _tar_octal(header[124:136], label)
        physical_payload_bytes += size
        if physical_payload_bytes > MAX_DECLARED_BYTES:
            raise HeldBitmainSignedTarManifestError(
                f"{label} physical payload and metadata bodies exceed safety limit"
            )
        typeflag = header[156:157]
        if typeflag == b"5" and size != 0:
            raise HeldBitmainSignedTarManifestError(
                f"{label} contains a directory with a non-zero body"
            )
        padded_size = (size + 511) & ~511
        if offset + padded_size > len(data):
            raise HeldBitmainSignedTarManifestError(f"{label} has a truncated raw member body")
        offset += padded_size
    raise HeldBitmainSignedTarManifestError(f"{label} has no complete tar end marker")


def _read_tar(data: bytes, label: str) -> Tuple[List[Dict[str, Any]], Dict[str, bytes]]:
    if not data.startswith(b"\x1f\x8b\x08"):
        raise HeldBitmainSignedTarManifestError(f"{label} is not gzip format")
    tar_bytes = _bounded_gzip(data, label, MAX_TAR_UNCOMPRESSED_BYTES)
    _validate_raw_tar_budget(tar_bytes, label)
    records: List[Dict[str, Any]] = []
    files: Dict[str, bytes] = {}
    seen = set()
    declared = 0
    try:
        with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r|") as archive:
            for index, member in enumerate(archive):
                if index >= MAX_MEMBERS:
                    raise HeldBitmainSignedTarManifestError(
                        f"{label} exceeds {MAX_MEMBERS} member safety limit"
                    )
                name = _safe_name(member.name, label)
                if name in seen:
                    raise HeldBitmainSignedTarManifestError(
                        f"{label} contains duplicate member {name!r}"
                    )
                seen.add(name)
                if member.isdir():
                    records.append(
                        {
                            "index": index,
                            "path": name,
                            "type": "directory",
                            "size_bytes": 0,
                            "sha256": None,
                        }
                    )
                    continue
                if not member.isfile():
                    raise HeldBitmainSignedTarManifestError(
                        f"{label} member {name!r} is not a regular file/directory"
                    )
                if member.size < 0 or member.size > MAX_MEMBER_BYTES:
                    raise HeldBitmainSignedTarManifestError(
                        f"{label} member {name!r} has unsafe size {member.size}"
                    )
                declared += member.size
                if declared > MAX_DECLARED_BYTES:
                    raise HeldBitmainSignedTarManifestError(
                        f"{label} declared content exceeds safety limit"
                    )
                stream = archive.extractfile(member)
                if stream is None:
                    raise HeldBitmainSignedTarManifestError(f"cannot read {label} member {name!r}")
                payload = stream.read(member.size + 1)
                if len(payload) != member.size:
                    raise HeldBitmainSignedTarManifestError(
                        f"{label} member {name!r} size mismatch"
                    )
                files[name] = payload
                records.append(
                    {
                        "index": index,
                        "path": name,
                        "type": "regular_file",
                        "size_bytes": member.size,
                        "sha256": _sha256(payload),
                    }
                )
    except HeldBitmainSignedTarManifestError:
        raise
    except (OSError, tarfile.TarError, EOFError) as exc:
        raise HeldBitmainSignedTarManifestError(f"invalid {label}: {exc}") from exc
    if not records:
        raise HeldBitmainSignedTarManifestError(f"{label} is empty")
    return records, files


def _bounded_ascii(files: Mapping[str, bytes], name: str, label: str) -> Optional[str]:
    payload = files.get(name)
    if payload is None:
        return None
    if len(payload) > MAX_TEXT_BYTES:
        raise HeldBitmainSignedTarManifestError(f"{label} {name} is unbounded")
    try:
        value = payload.decode("ascii").rstrip("\n")
    except UnicodeDecodeError as exc:
        raise HeldBitmainSignedTarManifestError(f"{label} {name} is not ASCII") from exc
    if not value or any(ord(character) < 0x20 for character in value):
        raise HeldBitmainSignedTarManifestError(f"{label} {name} is ambiguous text")
    return value


def _rsa4096_spki(pem: bytes, label: str) -> str:
    try:
        key = serialization.load_pem_public_key(pem)
    except (TypeError, ValueError) as exc:
        raise HeldBitmainSignedTarManifestError(f"{label} is invalid PEM") from exc
    if not isinstance(key, rsa.RSAPublicKey) or key.key_size != 4096:
        raise HeldBitmainSignedTarManifestError(f"{label} is not exact RSA-4096")
    der = key.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return _sha256(der)


def _bounded_gzip(data: bytes, label: str, limit: int) -> bytes:
    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
    try:
        result = decoder.decompress(data, limit + 1)
        if len(result) > limit or decoder.unconsumed_tail:
            raise HeldBitmainSignedTarManifestError(f"{label} expands beyond bounded policy")
        remaining = limit + 1 - len(result)
        result += decoder.flush(remaining)
    except zlib.error as exc:
        raise HeldBitmainSignedTarManifestError(f"{label} is invalid gzip: {exc}") from exc
    if len(result) > limit or not decoder.eof or decoder.unused_data:
        raise HeldBitmainSignedTarManifestError(
            f"{label} has overflow, truncation, or trailing data"
        )
    return result


def _payload_contained_root(nested_files: Mapping[str, bytes], pin: EmbeddedRootPin) -> bytes:
    image = nested_files.get(pin.nested_member)
    if image is None or len(image) < UBOOT_HEADER_BYTES:
        raise HeldBitmainSignedTarManifestError(
            f"missing U-Boot root evidence member {pin.nested_member!r}"
        )
    header = bytearray(image[:UBOOT_HEADER_BYTES])
    if struct.unpack_from(">I", header, 0)[0] != UBOOT_MAGIC:
        raise HeldBitmainSignedTarManifestError("root evidence ramdisk has bad U-Boot magic")
    stored_header_crc = struct.unpack_from(">I", header, 4)[0]
    header[4:8] = b"\x00" * 4
    if zlib.crc32(header) & 0xFFFFFFFF != stored_header_crc:
        raise HeldBitmainSignedTarManifestError("root evidence U-Boot header CRC drift")
    payload_size = struct.unpack_from(">I", header, 12)[0]
    payload_crc = struct.unpack_from(">I", header, 24)[0]
    payload = image[UBOOT_HEADER_BYTES:]
    if payload_size != len(payload) or zlib.crc32(payload) & 0xFFFFFFFF != payload_crc:
        raise HeldBitmainSignedTarManifestError("root evidence U-Boot payload CRC/size drift")
    if tuple(header[28:32]) != (5, 2, 3, 1):
        raise HeldBitmainSignedTarManifestError(
            "root evidence is not exact Linux/ARM/ramdisk/gzip U-Boot format"
        )
    uncompressed = _bounded_gzip(
        payload,
        "root evidence ramdisk",
        MAX_RAMDISK_UNCOMPRESSED_BYTES,
    )
    if len(uncompressed) != pin.uncompressed_size_bytes:
        raise HeldBitmainSignedTarManifestError("root evidence ramdisk uncompressed-size drift")
    end = pin.uncompressed_offset + pin.size_bytes
    if pin.uncompressed_offset < 0 or end > len(uncompressed):
        raise HeldBitmainSignedTarManifestError("root evidence offset is out of bounds")
    root = uncompressed[pin.uncompressed_offset : end]
    if _sha256(root) != pin.sha256:
        raise HeldBitmainSignedTarManifestError("payload-contained root SHA-256 drift")
    if _rsa4096_spki(root, pin.root_id) != pin.spki_sha256:
        raise HeldBitmainSignedTarManifestError("payload-contained root SPKI drift")
    return root


def _record_names(records: Iterable[Mapping[str, Any]]) -> Tuple[str, ...]:
    return tuple(str(record["path"]) for record in records)


def inspect_signed_tar(
    path: Union[str, os.PathLike],
    profile: SignedTarProfile,
    *,
    workspace_root: Optional[Union[str, os.PathLike]] = None,
    root_pins: Mapping[str, RootEvidencePin] = ROOT_EVIDENCE_PINS,
) -> Dict[str, Any]:
    """Inspect one exact profile without extraction, execution, or device contact."""

    archive_path = Path(path)
    if archive_path.name != profile.filename:
        raise HeldBitmainSignedTarManifestError("profile filename mismatch")
    outer = _read_bounded(archive_path, MAX_OUTER_BYTES, "outer archive")
    if len(outer) != profile.outer_size_bytes or _sha256(outer) != profile.outer_sha256:
        raise HeldBitmainSignedTarManifestError(f"outer size/SHA-256 drift for {profile.filename}")
    outer_records, outer_files = _read_tar(outer, "outer archive")
    if _record_names(outer_records) != profile.outer_members:
        raise HeldBitmainSignedTarManifestError(
            f"outer member-set/order drift for {profile.filename}"
        )
    nested = outer_files.get("fw.tar.gz")
    if nested is None:
        raise HeldBitmainSignedTarManifestError("signed envelope has no fw.tar.gz")
    if len(nested) != profile.nested_size_bytes or _sha256(nested) != profile.nested_sha256:
        raise HeldBitmainSignedTarManifestError(
            f"nested fw.tar.gz size/SHA-256 drift for {profile.filename}"
        )
    nested_records, nested_files = _read_tar(nested, "nested fw.tar.gz")
    if _record_names(nested_records) != profile.nested_members:
        raise HeldBitmainSignedTarManifestError(
            f"nested member-set/order drift for {profile.filename}"
        )
    outer_version = _bounded_ascii(outer_files, "version_number", "outer archive")
    nested_version = _bounded_ascii(nested_files, "version", "nested archive")
    if outer_version != profile.outer_version or nested_version != profile.nested_version:
        raise HeldBitmainSignedTarManifestError(
            f"model/version provenance drift for {profile.filename}"
        )

    signer_pem = outer_files.get("cert.pem", b"")
    signer_spki_sha256 = _rsa4096_spki(signer_pem, "embedded cert.pem")
    if len(outer_files.get("cert.pem.sig", b"")) != 512:
        raise HeldBitmainSignedTarManifestError("cert.pem.sig is not exact RSA-4096 size")
    if len(outer_files.get("fw.tar.gz.sig", b"")) != 512:
        raise HeldBitmainSignedTarManifestError("fw.tar.gz.sig is not exact RSA-4096 size")
    if len(outer_files.get("runme.sh.sig", b"")) != 512:
        raise HeldBitmainSignedTarManifestError("runme.sh.sig is not exact RSA-4096 size")

    trusted_root: Optional[Union[bytes, Path]] = None
    root_record: Dict[str, Any]
    embedded_pin = EMBEDDED_ROOT_PINS.get(profile.filename)
    if profile.root_id is None and embedded_pin is not None:
        root_bytes = _payload_contained_root(nested_files, embedded_pin)
        trusted_root = root_bytes
        root_record = {
            "state": "payload-contained-circular-evidence",
            "root_id": embedded_pin.root_id,
            "path": None,
            "source_locator": (
                f"outer/fw.tar.gz/{embedded_pin.nested_member}!"
                f"uboot[64:]!gzip[{embedded_pin.uncompressed_offset}:"
                f"{embedded_pin.uncompressed_offset + embedded_pin.size_bytes}]"
            ),
            "container_format": "u-boot-linux-arm-ramdisk-gzip",
            "uncompressed_container_size_bytes": embedded_pin.uncompressed_size_bytes,
            "uncompressed_offset": embedded_pin.uncompressed_offset,
            "size_bytes": embedded_pin.size_bytes,
            "pem_sha256": embedded_pin.sha256,
            "spki_sha256": embedded_pin.spki_sha256,
            "separate_held_artifact": False,
            "provenance": (
                "exact root bytes recovered from the signed payload whose chain they "
                "validate; proves cryptographic self-consistency only and is circular, "
                "not an external trust anchor"
            ),
        }
    elif profile.root_id is None:
        root_record = {
            "state": "not-held",
            "root_id": None,
            "path": None,
            "source_locator": None,
            "container_format": None,
            "uncompressed_container_size_bytes": None,
            "uncompressed_offset": None,
            "size_bytes": None,
            "pem_sha256": None,
            "spki_sha256": None,
            "separate_held_artifact": False,
            "provenance": (
                "no held root artifact in the bounded root set validates cert.pem.sig; "
                "the embedded signer can authenticate fw.tar.gz only"
            ),
        }
    else:
        pin = root_pins.get(profile.root_id)
        if pin is None:
            raise HeldBitmainSignedTarManifestError(f"missing root pin {profile.root_id!r}")
        base = Path(workspace_root) if workspace_root is not None else archive_path.parent.parent
        root_path = base / Path(pin.relative_path)
        root_bytes = _read_bounded(root_path, 64 * 1024, f"held root {pin.root_id}")
        if len(root_bytes) != pin.size_bytes or _sha256(root_bytes) != pin.sha256:
            raise HeldBitmainSignedTarManifestError(f"held root drift for {pin.root_id}")
        if _rsa4096_spki(root_bytes, f"held root {pin.root_id}") != pin.spki_sha256:
            raise HeldBitmainSignedTarManifestError(f"held root SPKI drift for {pin.root_id}")
        try:
            relative_root_path = root_path.relative_to(base).as_posix()
        except ValueError:
            relative_root_path = pin.relative_path
        trusted_root = root_path
        root_record = {
            "state": "held-local-evidence",
            "root_id": pin.root_id,
            "path": relative_root_path,
            "source_locator": relative_root_path,
            "container_format": None,
            "uncompressed_container_size_bytes": None,
            "uncompressed_offset": None,
            "size_bytes": pin.size_bytes,
            "pem_sha256": pin.sha256,
            "spki_sha256": pin.spki_sha256,
            "separate_held_artifact": True,
            "provenance": pin.provenance,
        }

    try:
        canonical = analyze_am2_vendor_capsule(
            archive_path,
            trusted_root_pem=trusted_root,
        )
    except Am2CapsuleError as exc:
        raise HeldBitmainSignedTarManifestError(
            f"canonical Bitmain archive verification failed: {exc}"
        ) from exc
    if canonical.envelope != "legacy-cert-fw-tar":
        raise HeldBitmainSignedTarManifestError("canonical envelope classification drift")
    if canonical.payload_signature_state != "verified":
        raise HeldBitmainSignedTarManifestError("fw.tar.gz signature is not verified")
    if trusted_root is not None:
        if canonical.signer_chain_state != "verified":
            raise HeldBitmainSignedTarManifestError("cert.pem root signature is not verified")
        if canonical.bootstrap_signature_state != "verified":
            raise HeldBitmainSignedTarManifestError("runme.sh root signature is not verified")
        if embedded_pin is not None and profile.root_id is None:
            signer_chain_state = "self-consistent-payload-contained-root"
            bootstrap_signature_state = "self-consistent-payload-contained-root"
            chain_scope = "circular-self-consistency-only; no separate root evidence"
        else:
            signer_chain_state = "verified-to-separate-held-root-evidence"
            bootstrap_signature_state = "verified-to-separate-held-root-evidence"
            chain_scope = "verified-to-separate-held-local-root-evidence"
    else:
        if canonical.signer_chain_state != "not-checked":
            raise HeldBitmainSignedTarManifestError("unexpected root-chain state")
        signer_chain_state = "not-checked"
        bootstrap_signature_state = "not-checked"
        chain_scope = "payload-verified; root-and-bootstrap-not-verifiable-from-held-roots"

    return {
        "path": archive_path.name,
        "format": {
            "outer": "gzip-compressed-tar",
            "envelope": "legacy-cert-fw-tar",
            "nested": "gzip-compressed-tar",
            "nested_locator": "outer/fw.tar.gz",
        },
        "identity_provenance": {
            "model_claim": profile.model_claim,
            "model_source": "outer filename claim only",
            "release_timestamp_claim": profile.release_timestamp_claim,
            "filename_suffix_claim": profile.filename_suffix_claim,
            "outer_version": outer_version,
            "outer_version_source": "signed outer/version_number bytes",
            "nested_version": nested_version,
            "nested_version_source": (
                "signed nested/version bytes" if nested_version is not None else "not present"
            ),
            "hardware_identity_authorized": False,
        },
        "outer": {
            "size_bytes": len(outer),
            "sha256": _sha256(outer),
            "members": outer_records,
        },
        "nested": {
            "size_bytes": len(nested),
            "sha256": _sha256(nested),
            "members": nested_records,
        },
        "signature": {
            "scheme": "rsa4096-pkcs1v15-sha256",
            "canonical_verifier": "dcent_toolbox.core.am2_vendor_capsule.analyze_am2_vendor_capsule",
            "signer_pem_sha256": _sha256(signer_pem),
            "signer_spki_sha256": signer_spki_sha256,
            "payload_signature_state": canonical.payload_signature_state,
            "signer_chain_state": signer_chain_state,
            "bootstrap_signature_state": bootstrap_signature_state,
            "selected_root_signature_math_state": (
                "verified" if trusted_root is not None else "not-checked"
            ),
            "chain_scope": chain_scope,
            "root_evidence": root_record,
            "production_trust_authorized": False,
        },
        "integrity": {
            "exact_profile": "verified",
            "outer_structure": "verified",
            "nested_structure": "verified",
            "payload_signature": "verified",
        },
        "proof_scope": {
            "classification": "offline-held-artifact-evidence-only",
            "archive_extraction_to_filesystem": False,
            "boarddesc_authority": False,
            "device_contact": "none",
            "execution_state": "not_started",
            "filesystem_mutation": False,
            "install_authority": False,
            "network_contact": "none",
            "output_file_writer_provided": False,
            "payload_substitution_authority": False,
            "recovery_authority": False,
            "writer_semantics_authority": False,
        },
    }


def _duplicate_groups(artifacts: Sequence[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    by_hash: Dict[Tuple[int, str], List[Dict[str, str]]] = {}
    for artifact in artifacts:
        archive_name = str(artifact["path"])
        for layer in ("outer", "nested"):
            container = artifact[layer]
            for member in container["members"]:
                digest = member["sha256"]
                if digest is None:
                    continue
                key = (int(member["size_bytes"]), str(digest))
                by_hash.setdefault(key, []).append(
                    {
                        "archive": archive_name,
                        "layer": layer,
                        "member": str(member["path"]),
                    }
                )
    groups = []
    for (size, digest), locations in sorted(by_hash.items(), key=lambda item: item[0][1]):
        if len(locations) > 1:
            groups.append(
                {
                    "sha256": digest,
                    "size_bytes": size,
                    "occurrence_count": len(locations),
                    "locations": sorted(
                        locations,
                        key=lambda item: (item["archive"].lower(), item["layer"], item["member"]),
                    ),
                }
            )
    return groups


def build_held_bitmain_signed_tar_corpus_manifest(
    corpus_root: Union[str, os.PathLike],
    *,
    workspace_root: Optional[Union[str, os.PathLike]] = None,
) -> Dict[str, Any]:
    """Build the exact eleven-artifact held corpus manifest, failing on drift."""

    root = Path(corpus_root)
    if root.is_symlink() or not root.is_dir():
        raise HeldBitmainSignedTarManifestError("corpus root is not a real directory")
    paths = sorted(root.rglob("*.tar.gz"), key=lambda item: item.name.lower())
    names = tuple(path.name for path in paths)
    expected_names = tuple(sorted(HELD_PROFILES, key=str.lower))
    if names != expected_names:
        missing = sorted(set(expected_names) - set(names), key=str.lower)
        unexpected = sorted(set(names) - set(expected_names), key=str.lower)
        raise HeldBitmainSignedTarManifestError(
            f"held tar corpus filename drift: missing={missing}, unexpected={unexpected}"
        )
    if any(path.parent != root for path in paths):
        raise HeldBitmainSignedTarManifestError(
            "held tar corpus layout drift: archives must be direct children"
        )
    base = Path(workspace_root) if workspace_root is not None else root.parent
    artifacts = [
        inspect_signed_tar(path, HELD_PROFILES[path.name], workspace_root=base) for path in paths
    ]
    root_states: Dict[str, int] = {}
    for artifact in artifacts:
        state = str(artifact["signature"]["root_evidence"]["state"])
        root_states[state] = root_states.get(state, 0) + 1
    return {
        "schema_version": SCHEMA_VERSION,
        "kind": "held_bitmain_signed_tar_corpus_manifest",
        "corpus_root": root.name,
        "artifacts": artifacts,
        "duplicate_member_payload_groups": _duplicate_groups(artifacts),
        "summary": {
            "artifact_count": len(artifacts),
            "outer_total_bytes": sum(int(item["outer"]["size_bytes"]) for item in artifacts),
            "nested_total_bytes": sum(int(item["nested"]["size_bytes"]) for item in artifacts),
            "outer_member_count": sum(len(item["outer"]["members"]) for item in artifacts),
            "nested_member_count": sum(len(item["nested"]["members"]) for item in artifacts),
            "payload_signature_verified_count": sum(
                item["signature"]["payload_signature_state"] == "verified" for item in artifacts
            ),
            "separate_held_root_chain_verified_count": sum(
                item["signature"]["signer_chain_state"] == "verified-to-separate-held-root-evidence"
                for item in artifacts
            ),
            "payload_contained_root_self_consistency_count": sum(
                item["signature"]["signer_chain_state"] == "self-consistent-payload-contained-root"
                for item in artifacts
            ),
            "archive_count_with_separate_held_root": sum(
                item["signature"]["root_evidence"]["separate_held_artifact"] for item in artifacts
            ),
            "archive_count_with_payload_contained_circular_root": sum(
                item["signature"]["root_evidence"]["state"] == "payload-contained-circular-evidence"
                for item in artifacts
            ),
            "root_evidence_state_counts": dict(sorted(root_states.items())),
        },
        "proof_scope": {
            "classification": "offline-held-artifact-evidence-only",
            "archive_extraction_to_filesystem": False,
            "boarddesc_authority": False,
            "device_contact": "none",
            "execution_state": "not_started",
            "filesystem_mutation": False,
            "install_authority": False,
            "network_contact": "none",
            "output_file_writer_provided": False,
            "payload_substitution_authority": False,
            "recovery_authority": False,
            "writer_semantics_authority": False,
        },
    }


def render_held_bitmain_signed_tar_corpus_manifest(
    corpus_root: Union[str, os.PathLike],
    *,
    workspace_root: Optional[Union[str, os.PathLike]] = None,
) -> str:
    manifest = build_held_bitmain_signed_tar_corpus_manifest(
        corpus_root,
        workspace_root=workspace_root,
    )
    return json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n"


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Emit a read-only manifest for the exact held Bitmain signed-tar corpus."
    )
    parser.add_argument("corpus_root", type=Path)
    parser.add_argument("--workspace-root", type=Path, default=None)
    args = parser.parse_args(argv)
    try:
        rendered = render_held_bitmain_signed_tar_corpus_manifest(
            args.corpus_root,
            workspace_root=args.workspace_root,
        )
    except HeldBitmainSignedTarManifestError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    sys.stdout.write(rendered)
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
