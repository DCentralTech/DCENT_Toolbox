# SPDX-License-Identifier: GPL-3.0-only
"""Closed recovery-only bundle: RAM boot and identity, never native install authority."""
from __future__ import annotations

import gzip
import hashlib
import io
import json
from pathlib import Path
import struct
import tarfile

from dcent_toolbox.core import am3_bb_modern_boot as modern
from dcent_toolbox.core.am3_bb_nand_transaction import KNOWN_BOOTLOADER_IMAGES, RECOVERY_FILES, _legacy_image
from dcent_toolbox.core.am3_bb_recovery_ramdisk import inspect_runtime, unique_object
from dcent_toolbox.core.install_package import (
    _load_release_pubkey_bytes, get_pinned_release_pubkey_hex, verify_detached_release_signature,
)

SCHEMA = "dcentos.bbctrl-recovery-card/v1"
HELPER_MEMBER = "transition/am3-bb-nand-window"
PAYLOADS = (*RECOVERY_FILES, HELPER_MEMBER)
MAX_BYTES = 80*1024*1024


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def static_arm_helper(data: bytes) -> None:
    if len(data) < 84 or data[:7] != b"\x7fELF\x01\x01\x01":
        raise ValueError("signed helper must be a little-endian ARM32 ELF")
    fields = struct.unpack("<16sHHIIIIIHHHHHH", data[:52])
    _ident, kind, machine, version, entry, phoff, _shoff, flags, ehsize, phsize, phnum, *_ = fields
    if (kind != 2 or machine != 40 or version != 1 or ehsize != 52 or phsize != 32 or
            not 1 <= phnum <= 64 or phoff < 52 or phoff+phnum*32 > len(data) or flags >> 24 != 5):
        raise ValueError("signed helper ELF target/program table differs")
    executable = False
    for number in range(phnum):
        ptype, offset, address, _physical, size, memory, attributes, _align = struct.unpack_from(
            "<8I", data, phoff+number*32)
        if ptype == 3:
            raise ValueError("signed helper must be static; PT_INTERP is refused")
        if ptype == 1:
            if size > memory or offset+size > len(data):
                raise ValueError("signed helper load segment is truncated")
            executable |= bool(attributes & 1 and address <= entry < address+memory)
    if not executable:
        raise ValueError("signed helper entry is outside executable load segments")


def validate_payloads(files: dict[str, bytes]) -> dict:
    if set(files) != set(PAYLOADS):
        raise ValueError("exact recovery-only payload set required")
    kernel, dtb, ramdisk = (files[name] for name in RECOVERY_FILES)
    if sha(kernel) != modern.RECOVERY_KERNEL_SHA256 or sha(dtb) != modern.RECOVERY_DTB_SHA256:
        raise ValueError("reviewed BBCtrl recovery kernel/DTB digests required")
    kernel_envelope = modern.kernel_envelope(kernel)
    _legacy_image(ramdisk, 3)
    static_arm_helper(files[HELPER_MEMBER])
    runtime = inspect_runtime(ramdisk[64:], expected_helper_sha256=sha(files[HELPER_MEMBER]))
    return {"kernel_envelope": kernel_envelope, "runtime": runtime}


def manifest_bytes(files: dict[str, bytes], bootloader_image_sha256: str) -> bytes:
    validate_payloads(files)
    if bootloader_image_sha256 not in KNOWN_BOOTLOADER_IMAGES:
        raise ValueError("independently decoded resident U-Boot profile required")
    manifest = {"schema": SCHEMA, "board_target": "am3-bb-s19jpro", "recovery_profile": modern.RECOVERY_PROFILE,
                "load_profile": modern.LOAD_PROFILE, "bootloader_image_sha256": bootloader_image_sha256,
                "native_install_authority": False, "automatic_installation": False,
                "files": {name: {"sha256": sha(data), "bytes": len(data)} for name, data in files.items()}}
    return (json.dumps(manifest, sort_keys=True, separators=(",", ":"))+"\n").encode()


def archive_bytes(files: dict[str, bytes]) -> bytes:
    output = io.BytesIO()
    with gzip.GzipFile(fileobj=output, mode="wb", mtime=0, filename="") as compressed:
        with tarfile.open(fileobj=compressed, mode="w|") as archive:
            for name, data in sorted(files.items()):
                info = tarfile.TarInfo(name)
                info.size, info.mode, info.uid, info.gid, info.mtime = len(data), 0o644, 0, 0, 0
                archive.addfile(info, io.BytesIO(data))
    return output.getvalue()


def read_bundle(path: Path) -> tuple[dict[str, bytes], str]:
    if path.is_symlink() or not path.is_file() or path.resolve() != path.absolute() or not 0 < path.stat().st_size <= MAX_BYTES:
        raise ValueError("bounded direct recovery bundle file required")
    with path.open("rb") as source:
        raw = source.read(MAX_BYTES+1)
    if len(raw) > MAX_BYTES:
        raise ValueError("recovery bundle exceeds its bound")
    files, total = {}, 0
    allowed = {*PAYLOADS, "manifest.json", "manifest.sig"}
    try:
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r|gz") as archive:
            for member in archive:
                if member.name not in allowed or member.name in files or not member.isfile():
                    raise ValueError("duplicate, aliased or unknown recovery bundle member")
                maximum = 65536 if member.name.startswith("manifest.") else 64*1024*1024
                if not 0 < member.size <= maximum or total+member.size > MAX_BYTES:
                    raise ValueError("recovery bundle member exceeds its bound")
                data = archive.extractfile(member).read(maximum+1)
                if len(data) != member.size:
                    raise ValueError("recovery bundle member is truncated")
                files[member.name] = data
                total += len(data)
    except (tarfile.TarError, EOFError) as exc:
        raise ValueError("recovery bundle archive differs") from exc
    return files, sha(raw)


def load_bundle(path: Path, *, signing_preparation: bool = False) -> dict:
    files, digest = read_bundle(path)
    expected = {*PAYLOADS, "manifest.json"}
    signature = files.get("manifest.sig")
    if set(files) not in (expected, expected | {"manifest.sig"}):
        raise ValueError("complete recovery-only bundle required")
    if signature is None:
        if not signing_preparation:
            raise ValueError("release signature required; unsigned input is only a signing preparation")
        signature_state = "awaiting_release_signature"
    else:
        if len(signature) != 64:
            raise ValueError("raw Ed25519 detached signature required")
        error = verify_detached_release_signature(manifest_bytes=files["manifest.json"], signature=signature, embedded_pubkey=None)
        if error:
            raise ValueError(error)
        # Attribute signer to the exact candidate that verified the signature
        # (never blindly report candidates[0] when a historical key verified).
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from dcent_toolbox.core.install_package import (
            _load_release_pubkey_bytes_list,
            get_pinned_release_pubkey_hexes,
        )
        public = None
        for candidate in _load_release_pubkey_bytes_list() or []:
            try:
                Ed25519PublicKey.from_public_bytes(candidate).verify(signature, files["manifest.json"])
                public = candidate
                break
            except Exception:
                continue
        if public is None:
            public = _load_release_pubkey_bytes()
        signature_state = ("verified_baked_release_pin" if public.hex() in get_pinned_release_pubkey_hexes()
                           else "verified_explicit_test_or_override_pin")
    manifest = json.loads(files["manifest.json"], object_pairs_hook=unique_object)
    if not isinstance(manifest, dict):
        raise ValueError("closed recovery-only manifest required")
    payloads = {name: files[name] for name in PAYLOADS}
    canonical = manifest_bytes(payloads, manifest.get("bootloader_image_sha256"))
    if files["manifest.json"] != canonical:
        raise ValueError("exact canonical recovery-only contract and payload digests required")
    return {"capsule_sha256": digest, "plan": {"schema": modern.SCHEMA, "console": "ttyS0",
            "load_profile": modern.LOAD_PROFILE, "recovery_profile": modern.RECOVERY_PROFILE,
            "bootloader_image_sha256": manifest["bootloader_image_sha256"],
            "sd_recovery_files": {name: sha(payloads[name]) for name in RECOVERY_FILES}},
            "files": payloads, "manifest_sha256": sha(canonical), "signature_state": signature_state,
            "verified_signer_public_key_sha256": sha(public) if signature is not None else None,
            "native_install_authority": False}


def signing_request(manifest: bytes) -> dict:
    public = bytes.fromhex(get_pinned_release_pubkey_hex())
    return {"schema": "dcentos.detached-recovery-signing-request/v1", "signed_bytes": "manifest.json",
            "manifest_sha256": sha(manifest), "manifest_bytes": len(manifest), "algorithm": "Ed25519",
            "required_release_public_key_hex": public.hex(), "required_release_public_key_sha256": sha(public),
            "signature_output": "manifest.sig", "signature_bytes": 64, "native_install_authority": False,
            "publication_authorized": False}
