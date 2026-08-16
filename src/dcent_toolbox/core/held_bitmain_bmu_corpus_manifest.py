# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Deterministic, read-only manifest for a held Bitmain BMU corpus.

The module inventories local ``.bmu`` files without extracting them.  It uses
the packaged BMU structural parser, hashes only bounded file regions, and
recursively describes merge-BMU children and single-BMU components.

This is an evidence surface, not an execution surface.  It contains no miner,
network, block-device, install, flash, payload-substitution, or output-file
writer API.  :func:`render_held_bitmain_bmu_manifest` returns canonical JSON;
the module entry point writes that JSON to stdout only.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import struct
import sys
import zlib
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed

from dcent_toolbox.bmu.parser import (
    BMU_MAGIC,
    SINGLE_BMU_HEADER_LEN,
    SINGLE_BMU_MAGIC,
    BmuFileDescriptor,
    BmuSingleHeader,
    parse_bmu,
    parse_single_bmu,
)
from dcent_toolbox.bmu.verify import BITMAIN_ROOT_PUBKEYS

SCHEMA_VERSION = 1
READ_CHUNK_BYTES = 1024 * 1024
RSA_SIGNATURE_BYTES = 256
MERGE_CRC32_OFFSET = 0x18
MERGE_CRC32_SIZE = 4
MAX_NESTING_DEPTH = 2

# Matches the public single-BMU verifier.  The ``-adv`` key signs advanced
# package material, not the embedded miner.pem, so it is deliberately absent.
MINER_PEM_ROOT_KEY_IDS = ("s21-hyd", "s19j-pro")

_MERGE_MAGIC_BYTES = struct.pack("<I", BMU_MAGIC)
_FR_MODEL_RE = re.compile(
    r"\((?P<date>\d{6})-(?P<model>.+?)\)(?: \(\d+\))?\.bmu$",
    re.IGNORECASE,
)
_ANTMINER_MODEL_RE = re.compile(
    r"^Antminer-(?P<model>.+?)-(?:merge-)?release-\d+\.bmu$",
    re.IGNORECASE,
)
_HASHBOARD_RE = re.compile(r"^(?:BHB|HHB|H6HB|NBS|NBP|BSL)[A-Z0-9X]+$", re.IGNORECASE)
_CONTROLLER_PREFIXES = ("zynq7007", "AMLCtrl", "CVCtrl", "BBCtrl")


class HeldBitmainBmuManifestError(ValueError):
    """A held-corpus artifact could not be represented safely."""


def _canonical_hex(value: int, width: int) -> str:
    return f"0x{value:0{width}x}"


def _read_exact(path: Path, offset: int, size: int) -> bytes:
    file_size = path.stat().st_size
    if offset < 0 or size < 0 or offset + size > file_size:
        raise HeldBitmainBmuManifestError(
            f"bounded read outside {path.name}: offset={offset}, size={size}, file_size={file_size}"
        )
    with path.open("rb") as stream:
        stream.seek(offset)
        data = stream.read(size)
    if len(data) != size:
        raise HeldBitmainBmuManifestError(
            f"short read from {path.name}: got {len(data)}, expected {size}"
        )
    return data


def _sha256_region(path: Path, offset: int, size: int) -> str:
    file_size = path.stat().st_size
    if offset < 0 or size < 0 or offset + size > file_size:
        raise HeldBitmainBmuManifestError(
            f"hash region outside {path.name}: offset={offset}, size={size}, file_size={file_size}"
        )
    digest = hashlib.sha256()
    remaining = size
    with path.open("rb") as stream:
        stream.seek(offset)
        while remaining:
            chunk = stream.read(min(READ_CHUNK_BYTES, remaining))
            if not chunk:
                raise HeldBitmainBmuManifestError(
                    f"short hash read from {path.name}: {remaining} bytes missing"
                )
            digest.update(chunk)
            remaining -= len(chunk)
    return digest.hexdigest()


def _merge_crc32(path: Path) -> Tuple[int, int]:
    """Return ``(stored, computed)`` with the stored field zeroed for CRC."""
    stored = int.from_bytes(_read_exact(path, MERGE_CRC32_OFFSET, MERGE_CRC32_SIZE), "little")
    checksum = 0
    absolute = 0
    with path.open("rb") as stream:
        while True:
            raw = stream.read(READ_CHUNK_BYTES)
            if not raw:
                break
            chunk = bytearray(raw)
            start = max(MERGE_CRC32_OFFSET - absolute, 0)
            end = min(MERGE_CRC32_OFFSET + MERGE_CRC32_SIZE - absolute, len(chunk))
            if start < end:
                chunk[start:end] = b"\x00" * (end - start)
            checksum = zlib.crc32(chunk, checksum)
            absolute += len(raw)
    return stored, checksum & 0xFFFFFFFF


def _rsa_key(pem: bytes) -> Optional[rsa.RSAPublicKey]:
    try:
        key = serialization.load_pem_public_key(pem)
    except (TypeError, ValueError):
        return None
    if not isinstance(key, rsa.RSAPublicKey) or key.key_size != 2048:
        return None
    return key


def _verify_raw_signature(
    key: rsa.RSAPublicKey,
    signature: bytes,
    payload: bytes,
) -> bool:
    try:
        key.verify(signature, payload, padding.PKCS1v15(), hashes.SHA256())
    except (InvalidSignature, ValueError):
        return False
    return True


def _verify_digest_signature(
    key: rsa.RSAPublicKey,
    signature: bytes,
    digest: bytes,
) -> bool:
    try:
        key.verify(
            signature,
            digest,
            padding.PKCS1v15(),
            Prehashed(hashes.SHA256()),
        )
    except (InvalidSignature, ValueError):
        return False
    return True


def _model_from_filename(filename: str) -> Optional[str]:
    match = _FR_MODEL_RE.search(filename)
    if match is None:
        match = _ANTMINER_MODEL_RE.match(filename)
    if match is None:
        return None
    model = " ".join(match.group("model").replace("-", " ").split())
    return f"Antminer {model}"


def _controller_from_component_layout(
    descriptors: Sequence[BmuFileDescriptor],
) -> Optional[str]:
    type_ids = tuple(item.type_id for item in descriptors)
    if type_ids == (9,):
        return "AMLCtrl"
    if type_ids == (0, 1, 2):
        return "CVCtrl"
    if type_ids == (0, 1, 2, 3, 4, 5, 6):
        return "zynq7007"
    return None


def _split_variant(variant: str) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    for prefix in _CONTROLLER_PREFIXES:
        if variant == prefix:
            return prefix, None, None
        marker = f"{prefix}_"
        if variant.startswith(marker):
            selector = variant[len(marker) :]
            hashboard = selector if _HASHBOARD_RE.fullmatch(selector) else None
            return prefix, selector, hashboard
    if "_" in variant:
        controller, selector = variant.split("_", 1)
        hashboard = selector if _HASHBOARD_RE.fullmatch(selector) else None
        return controller or None, selector or None, hashboard
    return variant or None, None, None


def _tuple_record(
    *,
    model: Optional[str],
    controller: Optional[str],
    hardware_selector: Optional[str],
    hashboard: Optional[str],
    source: str,
) -> Dict[str, Any]:
    return {
        "model": model,
        "controller": controller,
        "hardware_selector": hardware_selector,
        "hashboard": hashboard,
        "evidence_source": source,
        "execution_identity_authorized": False,
    }


def _component_record(
    path: Path,
    base_offset: int,
    descriptor: BmuFileDescriptor,
    miner_key: Optional[rsa.RSAPublicKey],
    locator: str,
) -> Tuple[Dict[str, Any], bytes, bytes, Optional[bool]]:
    data_offset = base_offset + descriptor.data_offset
    signature_offset = base_offset + descriptor.sig_offset
    data_sha256 = _sha256_region(path, data_offset, descriptor.size)
    signature = _read_exact(path, signature_offset, RSA_SIGNATURE_BYTES)
    signature_sha256 = hashlib.sha256(signature).hexdigest()
    verified: Optional[bool] = None
    if miner_key is not None:
        verified = _verify_digest_signature(
            miner_key,
            signature,
            bytes.fromhex(data_sha256),
        )
    record = {
        "locator": locator,
        "format": "single_bmu_component",
        "index": descriptor.index,
        "type_id": descriptor.type_id,
        "name": descriptor.name,
        "offset": descriptor.data_offset,
        "size_bytes": descriptor.size,
        "sha256": data_sha256,
        "payload_scope": "opaque_datafile" if descriptor.type_id == 9 else "firmware_component",
        "signature": {
            "scheme": "rsa2048-pkcs1v15-sha256",
            "present": any(signature),
            "size_bytes": len(signature),
            "sha256": signature_sha256,
            "verified_by_embedded_miner_key": verified,
        },
        "install_authority": False,
    }
    return record, bytes.fromhex(data_sha256), bytes.fromhex(signature_sha256), verified


def _single_region_record(
    path: Path,
    *,
    base_offset: int,
    region_size: int,
    locator: str,
    tuple_record: Dict[str, Any],
    depth: int,
) -> Dict[str, Any]:
    if depth > MAX_NESTING_DEPTH:
        raise HeldBitmainBmuManifestError(f"BMU nesting exceeds {MAX_NESTING_DEPTH}: {locator}")
    if region_size < SINGLE_BMU_HEADER_LEN:
        raise HeldBitmainBmuManifestError(
            f"single BMU region too small at {locator}: {region_size}"
        )
    header = BmuSingleHeader.from_bytes(_read_exact(path, base_offset, SINGLE_BMU_HEADER_LEN))
    size_matches = header.expected_file_size() == region_size
    file_count_matches = header.content_popcount == header.file_count
    if not size_matches or not file_count_matches:
        raise HeldBitmainBmuManifestError(
            f"single BMU structure mismatch at {locator}: "
            f"size_matches={size_matches}, file_count_matches={file_count_matches}"
        )

    miner_key = _rsa_key(header.miner_pem)
    miner_pem_signature_present = any(header.pem_signature)
    miner_pem_signature_verified: Optional[bool] = None
    root_key_id: Optional[str] = None
    loaded_roots = 0
    for key_id in MINER_PEM_ROOT_KEY_IDS:
        root_pem = BITMAIN_ROOT_PUBKEYS.get(key_id)
        if root_pem is None:
            continue
        root_key = _rsa_key(root_pem)
        if root_key is None:
            continue
        loaded_roots += 1
        if _verify_raw_signature(root_key, header.pem_signature, header.miner_pem):
            miner_pem_signature_verified = True
            root_key_id = key_id
            break
    if miner_pem_signature_verified is None and loaded_roots:
        miner_pem_signature_verified = False

    components: List[Dict[str, Any]] = []
    component_digests: List[bytes] = []
    signature_digests: List[bytes] = []
    component_verdicts: List[Optional[bool]] = []
    for descriptor in header.files:
        component, data_digest, signature_digest, verdict = _component_record(
            path,
            base_offset,
            descriptor,
            miner_key,
            f"{locator}/component={descriptor.index}",
        )
        components.append(component)
        component_digests.append(data_digest)
        signature_digests.append(signature_digest)
        component_verdicts.append(verdict)

    master_signature = _read_exact(
        path,
        base_offset + region_size - RSA_SIGNATURE_BYTES,
        RSA_SIGNATURE_BYTES,
    )
    master_input = bytearray(hashlib.sha256(header.raw_header).digest())
    for digest in component_digests:
        master_input.extend(digest)
    for digest in signature_digests:
        master_input.extend(digest)
    master_verified: Optional[bool] = None
    if miner_key is not None:
        master_verified = _verify_raw_signature(miner_key, master_signature, bytes(master_input))

    chain_verified = (
        miner_pem_signature_verified is True
        and master_verified is True
        and all(verdict is True for verdict in component_verdicts)
    )
    if chain_verified:
        chain_status = "verified"
    elif (
        miner_pem_signature_verified is False
        or master_verified is False
        or any(verdict is False for verdict in component_verdicts)
        or miner_key is None
    ):
        chain_status = "failed"
    else:
        chain_status = "not_verifiable"

    return {
        "locator": locator,
        "format": "single_bmu",
        "offset": base_offset,
        "size_bytes": region_size,
        "sha256": _sha256_region(path, base_offset, region_size),
        "tuple": tuple_record,
        "header": {
            "magic": _canonical_hex(header.magic, 2),
            "miner_type_hash": _canonical_hex(header.miner_type_hash, 16),
            "firmware_version": header.firmware_version,
            "content_bitmap": _canonical_hex(header.content_bitmap, 4),
            "file_count": header.file_count,
            "comment": header.comment,
        },
        "integrity": {
            "structural_status": "verified",
            "size_matches": size_matches,
            "file_count_matches_bitmap": file_count_matches,
            "signature_chain_status": chain_status,
            "miner_pem": {
                "size_bytes": len(header.miner_pem),
                "sha256": hashlib.sha256(header.miner_pem).hexdigest(),
                "rsa2048_well_formed": miner_key is not None,
                "signature_present": miner_pem_signature_present,
                "signature_sha256": hashlib.sha256(header.pem_signature).hexdigest(),
                "signature_verified": miner_pem_signature_verified,
                "root_key_id": root_key_id,
                "root_key_ids_tried": list(MINER_PEM_ROOT_KEY_IDS),
            },
            "master_signature": {
                "present": any(master_signature),
                "size_bytes": len(master_signature),
                "sha256": hashlib.sha256(master_signature).hexdigest(),
                "verified_by_embedded_miner_key": master_verified,
            },
        },
        "children": components,
        "proof_scope": "offline-held-artifact-evidence-only",
        "install_authority": False,
        "flash_authority": False,
    }


def _standalone_single_record(path: Path, relative_path: str) -> Dict[str, Any]:
    # Invoke the public parser first so the standalone path follows the same
    # structural admission path as the rest of Toolbox.
    container = parse_single_bmu(path)
    model = _model_from_filename(path.name)
    controller = _controller_from_component_layout(container.header.files)
    tuple_record = _tuple_record(
        model=model,
        controller=controller,
        hardware_selector=None,
        hashboard=None,
        source="filename-and-component-layout-inference",
    )
    record = _single_region_record(
        path,
        base_offset=0,
        region_size=container.file_size,
        locator=relative_path,
        tuple_record=tuple_record,
        depth=0,
    )
    record["path"] = relative_path
    return record


def _merge_record(path: Path, relative_path: str) -> Dict[str, Any]:
    container = parse_bmu(path)
    if len(container.partitions) != container.header.part_count:
        raise HeldBitmainBmuManifestError(f"merge partition count mismatch in {relative_path}")
    stored_crc32, computed_crc32 = _merge_crc32(path)
    if stored_crc32 != computed_crc32:
        raise HeldBitmainBmuManifestError(
            f"merge CRC32 mismatch in {relative_path}: "
            f"stored={_canonical_hex(stored_crc32, 8)}, "
            f"computed={_canonical_hex(computed_crc32, 8)}"
        )

    regions: List[Tuple[int, int]] = []
    children: List[Dict[str, Any]] = []
    file_size = container.file_size
    for partition in container.partitions:
        start = partition.bmu_offset
        end = start + partition.part_size
        if start < container.header.data_start or partition.part_size <= 0 or end > file_size:
            raise HeldBitmainBmuManifestError(
                f"invalid partition bounds in {relative_path} partition {partition.index}: "
                f"offset={start}, size={partition.part_size}, file_size={file_size}"
            )
        if any(start < prior_end and prior_start < end for prior_start, prior_end in regions):
            raise HeldBitmainBmuManifestError(
                f"overlapping partitions in {relative_path} at index {partition.index}"
            )
        regions.append((start, end))
        magic = _read_exact(path, start, 4)
        if magic[0] != SINGLE_BMU_MAGIC:
            nested_format = "merge_bmu" if magic == _MERGE_MAGIC_BYTES else magic.hex()
            raise HeldBitmainBmuManifestError(
                f"unsupported nested format in {relative_path} partition "
                f"{partition.index}: {nested_format}"
            )
        controller, selector, hashboard = _split_variant(partition.variant_name)
        tuple_record = _tuple_record(
            model=partition.hw_version or None,
            controller=controller,
            hardware_selector=selector,
            hashboard=hashboard,
            source="merge-partition-table-crc32-bound",
        )
        child = _single_region_record(
            path,
            base_offset=start,
            region_size=partition.part_size,
            locator=f"{relative_path}#partition={partition.index}",
            tuple_record=tuple_record,
            depth=1,
        )
        child["partition"] = {
            "index": partition.index,
            "variant_name": partition.variant_name,
            "hardware_version": partition.hw_version,
            "filename": partition.filename,
        }
        children.append(child)

    return {
        "path": relative_path,
        "locator": relative_path,
        "format": "merge_bmu",
        "size_bytes": file_size,
        "sha256": _sha256_region(path, 0, file_size),
        "header": {
            "magic": _canonical_hex(container.header.magic, 8),
            "version": container.header.version,
            "partition_count": container.header.part_count,
            "data_start": container.header.data_start,
            "filename": container.header.filename,
        },
        "integrity": {
            "structural_status": "verified",
            "crc32": {
                "status": "verified",
                "stored": _canonical_hex(stored_crc32, 8),
                "computed": _canonical_hex(computed_crc32, 8),
            },
            "outer_signature_scheme": "none; integrity is CRC32 plus nested RSA chains",
        },
        "children": children,
        "proof_scope": "offline-held-artifact-evidence-only",
        "install_authority": False,
        "flash_authority": False,
    }


def _discover_bmu_files(corpus_root: Path) -> List[Path]:
    if not corpus_root.exists() or not corpus_root.is_dir():
        raise HeldBitmainBmuManifestError(f"corpus root is not a directory: {corpus_root}")
    if corpus_root.is_symlink():
        raise HeldBitmainBmuManifestError(f"corpus root must not be a symlink: {corpus_root}")

    found: List[Path] = []
    for current, directory_names, file_names in os.walk(corpus_root, followlinks=False):
        directory_names.sort()
        file_names.sort()
        current_path = Path(current)
        for directory_name in directory_names:
            directory = current_path / directory_name
            if directory.is_symlink():
                raise HeldBitmainBmuManifestError(
                    f"symlink directory refused inside corpus: {directory}"
                )
        for file_name in file_names:
            if Path(file_name).suffix.lower() != ".bmu":
                continue
            candidate = current_path / file_name
            if candidate.is_symlink() or not candidate.is_file():
                raise HeldBitmainBmuManifestError(
                    f"non-regular or symlink BMU refused: {candidate}"
                )
            found.append(candidate)
    found.sort(key=lambda item: item.relative_to(corpus_root).as_posix())
    if not found:
        raise HeldBitmainBmuManifestError(f"no .bmu files found under {corpus_root}")
    return found


def _summarize_nested(
    records: Iterable[Dict[str, Any]],
) -> Tuple[Dict[str, int], int, Dict[str, int], int]:
    formats: Dict[str, int] = {}
    component_count = 0
    signature_chain_counts: Dict[str, int] = {}
    single_bmu_record_count = 0
    for record in records:
        if record.get("format") == "single_bmu":
            single_nodes = [record]
        else:
            single_nodes = [
                child for child in record.get("children", []) if child.get("format") == "single_bmu"
            ]
            for child in single_nodes:
                child_format = child["format"]
                formats[child_format] = formats.get(child_format, 0) + 1
        for node in single_nodes:
            single_bmu_record_count += 1
            component_count += len(node.get("children", []))
            status = node["integrity"]["signature_chain_status"]
            signature_chain_counts[status] = signature_chain_counts.get(status, 0) + 1
    return (
        dict(sorted(formats.items())),
        component_count,
        dict(sorted(signature_chain_counts.items())),
        single_bmu_record_count,
    )


def build_held_bitmain_bmu_manifest(corpus_root: Path) -> Dict[str, Any]:
    """Return a deterministic manifest for every local BMU below ``corpus_root``.

    Unsupported magic, truncated structures, out-of-bounds or overlapping
    partitions, structural single-BMU mismatches, and merge CRC failures raise
    :class:`HeldBitmainBmuManifestError`.  Cryptographic failures remain
    represented as failures so the evidence corpus can still be inventoried;
    they never become execution authority.
    """
    root = Path(corpus_root)
    files = _discover_bmu_files(root)
    artifacts: List[Dict[str, Any]] = []
    format_counts: Dict[str, int] = {}
    paths_by_sha256: Dict[str, List[str]] = {}

    for path in files:
        relative_path = path.relative_to(root).as_posix()
        magic = _read_exact(path, 0, min(4, path.stat().st_size))
        if magic[:1] == bytes([SINGLE_BMU_MAGIC]):
            artifact = _standalone_single_record(path, relative_path)
        elif magic == _MERGE_MAGIC_BYTES:
            artifact = _merge_record(path, relative_path)
        else:
            raise HeldBitmainBmuManifestError(
                f"unsupported BMU magic in {relative_path}: {magic.hex()}"
            )
        artifacts.append(artifact)
        artifact_format = artifact["format"]
        format_counts[artifact_format] = format_counts.get(artifact_format, 0) + 1
        paths_by_sha256.setdefault(artifact["sha256"], []).append(relative_path)

    duplicate_groups = [
        {"sha256": digest, "paths": sorted(paths)}
        for digest, paths in sorted(paths_by_sha256.items())
        if len(paths) > 1
    ]
    (
        nested_format_counts,
        component_count,
        signature_chain_counts,
        single_bmu_record_count,
    ) = _summarize_nested(artifacts)
    return {
        "schema_version": SCHEMA_VERSION,
        "kind": "held_bitmain_bmu_corpus_manifest",
        "generator": "dcent_toolbox.core.held_bitmain_bmu_corpus_manifest",
        "source_root_label": root.name,
        "selection": {
            "recursive": True,
            "filename_suffix": ".bmu",
            "symlinks_allowed": False,
        },
        "proof_scope": {
            "classification": "offline-held-artifact-evidence-only",
            "device_contact": "none",
            "network_contact": "none",
            "filesystem_mutation": False,
            "output_file_writer_provided": False,
            "install_authority": False,
            "flash_authority": False,
            "payload_substitution_authority": False,
            "persistent_write_authority": False,
            "mining_runtime_authority": False,
        },
        "summary": {
            "outer_file_count": len(artifacts),
            "outer_total_bytes": sum(item["size_bytes"] for item in artifacts),
            "outer_format_counts": dict(sorted(format_counts.items())),
            "nested_format_counts": nested_format_counts,
            "single_bmu_record_count": single_bmu_record_count,
            "single_bmu_signature_chain_counts": signature_chain_counts,
            "component_count": component_count,
            "unique_outer_sha256_count": len(paths_by_sha256),
            "duplicate_outer_sha256_groups": duplicate_groups,
        },
        "artifacts": artifacts,
    }


def render_held_bitmain_bmu_manifest(corpus_root: Path) -> str:
    """Return canonical JSON with stable ordering and a trailing newline."""
    manifest = build_held_bitmain_bmu_manifest(corpus_root)
    return (
        json.dumps(
            manifest,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        )
        + "\n"
    )


def _argument_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Render a read-only held Bitmain BMU corpus manifest to stdout."
    )
    parser.add_argument("corpus_root", type=Path, help="Directory containing held .bmu files")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Print canonical JSON to stdout; report fail-closed errors on stderr."""
    args = _argument_parser().parse_args(argv)
    try:
        rendered = render_held_bitmain_bmu_manifest(args.corpus_root)
    except (HeldBitmainBmuManifestError, FileNotFoundError, OSError, ValueError) as exc:
        print(f"held-bmu-manifest: {exc}", file=sys.stderr)
        return 2
    sys.stdout.write(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
