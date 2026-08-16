"""Build an Experimental DCENT_OS SD image from an exact Xilinx donor.

This is the composition layer above :mod:`am2_xilinx_payload_codec`.  It keeps
the exact target-bound BOOT/kernel/DTB/uEnv files, replaces only the encoded
ramdisk bytes, validates the full FAT image again, and publishes a regular host
``.img`` plus manifest and SHA sidecar using exclusive-create/readback rules.

The produced image is an external, RAM-root boot candidate.  It does not run
the vendor NAND installer and it authorizes no persistent-storage mutation.
Physical cold boot remains an Experimental beta witness rung.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import stat
import struct
from dataclasses import asdict, dataclass

from dcent_toolbox.core.am2_xilinx_payload_codec import (
    Am2XilinxPayloadCodecError,
    decode_candidate_update,
    decode_vendor_update,
    encode_update_for_exact_boot,
    validate_dcent_legacy_ramdisk,
)
from dcent_toolbox.core.am2_xilinx_recovery import (
    AM2_XILINX_RECOVERY_PROFILES,
    IMAGE_BYTES,
    Am2XilinxRecoveryError,
    _fat16_files,
    _inspect,
    _is_reparse,
    _owned_identity,
    _path_key,
    _preflight_output_paths,
    _write_all,
)


class Am2XilinxDcentMediaError(ValueError):
    """The requested DCENT external-media operation is not safely admitted."""


MANIFEST_SCHEMA = "dcent.am2_xilinx_dcent_external_media.v1"
RAMDISK_MANIFEST_SCHEMA = "dcentos.am2_xilinx_legacy_ramdisk.v1"
MAX_RAMDISK_FILE_BYTES = 32 * 1024 * 1024
MAX_RAMDISK_MANIFEST_BYTES = 1024 * 1024


@dataclass(frozen=True)
class Am2XilinxDcentMediaResult:
    state: str
    success: bool
    target: str
    payload_board_target: str
    source_path: str
    output_path: str
    manifest_path: str
    sha256_path: str
    source_image_sha256: str
    output_image_sha256: str
    dcent_ramdisk_sha256: str
    dcent_ramdisk_manifest_path: str
    dcent_ramdisk_manifest_sha256: str
    ramdisk_manifest_binding_verified: bool
    init_surface_allowlist_verified: bool
    pid1_binary_self_hash_binding_verified: bool
    pid1_external_media_gate_release_attested: bool
    ramdisk_provenance_verified: bool
    external_media_policy_contract_verified: bool
    encoded_update_sha256: str
    proof_scope: str
    maturity: str
    device_contact: str
    network_contact: str
    block_device_write: str
    host_artifact_materialization_authorized: bool
    experimental_external_media_write_authorized: bool
    experimental_operator_boot_authorized: bool
    hardware_identity_binding: str
    hardware_identity_witnessed: bool
    signature_trust_verified: bool
    detached_signature_state: str
    vendor_nand_execution_authorized: bool
    persistent_storage_write_authorized: bool
    cold_boot_witnessed: bool
    requires_sd_present: bool
    message: str

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def _sha256(data: bytes | bytearray) -> str:
    return hashlib.sha256(data).hexdigest()


def _read_regular_single_link(
    path: Path,
    *,
    label: str = "DCENT ramdisk",
    minimum_bytes: int = 64,
    maximum_bytes: int = MAX_RAMDISK_FILE_BYTES,
) -> bytes:
    try:
        before = os.lstat(path)
    except OSError as exc:
        raise Am2XilinxDcentMediaError(f"cannot stat {label}: {exc}") from exc
    if (
        not stat.S_ISREG(before.st_mode)
        or _is_reparse(before)
        or getattr(before, "st_nlink", 1) != 1
    ):
        raise Am2XilinxDcentMediaError(
            f"{label} must be a non-reparse regular file with one hard link"
        )
    if before.st_size < minimum_bytes or before.st_size > maximum_bytes:
        raise Am2XilinxDcentMediaError(f"{label} size is outside the safe bound")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise Am2XilinxDcentMediaError(f"cannot open {label} safely: {exc}") from exc
    try:
        opened = os.fstat(descriptor)
        if (
            not stat.S_ISREG(opened.st_mode)
            or getattr(opened, "st_nlink", 1) != 1
            or (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino)
        ):
            raise Am2XilinxDcentMediaError(f"{label} identity changed while opening")
        chunks: list[bytes] = []
        remaining = before.st_size
        while remaining:
            chunk = os.read(descriptor, min(1024 * 1024, remaining))
            if not chunk:
                raise Am2XilinxDcentMediaError(f"{label} was truncated while reading")
            chunks.append(chunk)
            remaining -= len(chunk)
        if os.read(descriptor, 1):
            raise Am2XilinxDcentMediaError(f"{label} grew while reading")
        after = os.fstat(descriptor)
        try:
            pathname_after = os.lstat(path)
        except OSError as exc:
            raise Am2XilinxDcentMediaError(f"{label} disappeared while reading") from exc
        if (
            after.st_size != opened.st_size
            or after.st_mtime_ns != opened.st_mtime_ns
            or after.st_ctime_ns != opened.st_ctime_ns
            or (pathname_after.st_dev, pathname_after.st_ino)
            != (opened.st_dev, opened.st_ino)
        ):
            raise Am2XilinxDcentMediaError(f"{label} changed while reading")
        return b"".join(chunks)
    finally:
        os.close(descriptor)


def _validate_ramdisk_producer_manifest(
    manifest_bytes: bytes,
    *,
    ramdisk_path: Path,
    ramdisk: bytes,
    expected_board_target: str,
) -> tuple[dict[str, object], str]:
    try:
        document = json.loads(manifest_bytes)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise Am2XilinxDcentMediaError(
            "DCENT ramdisk producer manifest is not valid UTF-8 JSON"
        ) from exc
    if not isinstance(document, dict):
        raise Am2XilinxDcentMediaError("DCENT ramdisk producer manifest must be an object")
    expected_scalars = {
        "schema": RAMDISK_MANIFEST_SCHEMA,
        "product": "DCENT_OS",
        "artifact_type": "uboot-legacy-linux-arm-gzip-initramfs",
        "build_target": expected_board_target,
        "payload_board_target": expected_board_target,
        "control_board_family": "zynq-bm3-am2",
        "state": "host-artifact-generated-readback-verified",
        "maturity": "Experimental",
        "device_contact": "none",
        "network_contact": "none",
        "block_device_write": "none",
    }
    for key, expected in expected_scalars.items():
        if document.get(key) != expected:
            raise Am2XilinxDcentMediaError(
                f"DCENT ramdisk producer manifest {key} mismatch"
            )
    output = document.get("output")
    if not isinstance(output, dict):
        raise Am2XilinxDcentMediaError("DCENT ramdisk producer manifest has no output object")
    if (
        output.get("name") != ramdisk_path.name
        or output.get("size") != len(ramdisk)
        or output.get("sha256") != _sha256(ramdisk)
    ):
        raise Am2XilinxDcentMediaError(
            "DCENT ramdisk producer manifest does not bind the supplied output bytes"
        )
    external = document.get("external_media_cpio")
    if not isinstance(external, dict):
        raise Am2XilinxDcentMediaError(
            "DCENT ramdisk producer manifest has no external-media CPIO contract"
        )
    required_true = {
        "external_media_marker_inserted",
        "idle_first_config_verified",
        "policy_scripts_verified",
    }
    if any(document.get(key) is not True for key in required_true) or any(
        external.get(key) is not True
        for key in {
            "ephemeral_marker_inserted",
            "idle_first_config_verified",
            "policy_scripts_verified",
        }
    ):
        raise Am2XilinxDcentMediaError(
            "DCENT ramdisk producer manifest lacks the ephemeral idle-first policy proof"
        )
    if external.get("ephemeral_marker") != "/etc/dcentos/external-media-ephemeral-root":
        raise Am2XilinxDcentMediaError("DCENT ramdisk producer marker path mismatch")
    if (
        external.get("unexpected_auto_start_members_present") is not False
        or external.get("custom_pid1_broad_enumeration_contained_by_artifact_filter")
        is not True
        or external.get("pid1_binary_self_hash_binding_verified") is not True
        or external.get("pid1_external_media_start_order")
        != [
            "S45persistent",
            "S01syslogd",
            "S02klogd",
            "S40network",
            "S41ntp",
            "S43logrotate",
            "S50dropbear",
        ]
        or external.get("pid1_external_media_gate_release_attested") is not False
        or external.get("ephemeral_policy_semantics_proven") is not False
    ):
        raise Am2XilinxDcentMediaError(
            "DCENT ramdisk producer manifest has an invalid init-surface proof ceiling"
        )
    authority_false = {
        "external_media_write_authorized",
        "operator_boot_authorized",
        "persistent_install_authorized",
        "vendor_nand_execution_authorized",
    }
    if any(document.get(key) is not False for key in authority_false):
        raise Am2XilinxDcentMediaError(
            "DCENT ramdisk producer manifest overstates downstream authority"
        )
    return document, _sha256(manifest_bytes)


def _replace_exact_fat16_file(image: bytes, filename: str, replacement: bytes) -> bytes:
    """Replace one exact-size FAT16 root file across its verified cluster chain."""

    # First validate the complete MBR/FAT/file-set contract and capture the
    # exact old file.  This also rejects cyclic/shared/out-of-range chains.
    files = _fat16_files(image)
    old = files.get(filename)
    if old is None or len(old) != len(replacement):
        raise Am2XilinxDcentMediaError("replacement does not match the exact FAT file window")

    base = 512
    bpb = image[base : base + 512]
    bytes_per_sector = struct.unpack_from("<H", bpb, 11)[0]
    sectors_per_cluster = bpb[13]
    reserved = struct.unpack_from("<H", bpb, 14)[0]
    fat_count = bpb[16]
    root_entries = struct.unpack_from("<H", bpb, 17)[0]
    fat_sectors = struct.unpack_from("<H", bpb, 22)[0]
    fat_offset = base + reserved * bytes_per_sector
    root_offset = base + (reserved + fat_count * fat_sectors) * bytes_per_sector
    root_bytes = root_entries * 32
    data_offset = root_offset + root_bytes
    cluster_bytes = sectors_per_cluster * bytes_per_sector

    first_cluster = 0
    file_size = -1
    long_names: list[str] = []
    for offset in range(root_offset, root_offset + root_bytes, 32):
        entry = image[offset : offset + 32]
        if entry[0] == 0:
            break
        if entry[0] == 0xE5:
            long_names = []
            continue
        if entry[11] == 0x0F:
            raw_name = entry[1:11] + entry[14:26] + entry[28:32]
            piece = "".join(
                chr(value)
                for value in struct.unpack("<13H", raw_name)
                if value not in (0, 0xFFFF)
            )
            long_names.insert(0, piece)
            continue
        if entry[11] & 0x18:
            long_names = []
            continue
        short = entry[:8].decode("ascii", "strict").rstrip()
        extension = entry[8:11].decode("ascii", "strict").rstrip()
        name = "".join(long_names) if long_names else short + (
            f".{extension}" if extension else ""
        )
        long_names = []
        if name == filename:
            first_cluster = struct.unpack_from("<H", entry, 26)[0]
            file_size = struct.unpack_from("<I", entry, 28)[0]
            break
    if first_cluster < 2 or file_size != len(replacement):
        raise Am2XilinxDcentMediaError("exact FAT directory entry was not retained")

    output = bytearray(image)
    current = first_cluster
    consumed = 0
    seen: set[int] = set()
    while 2 <= current < 0xFFF8 and consumed < len(replacement):
        if current in seen:
            raise Am2XilinxDcentMediaError("FAT replacement chain is cyclic")
        seen.add(current)
        start = data_offset + (current - 2) * cluster_bytes
        amount = min(cluster_bytes, len(replacement) - consumed)
        output[start : start + amount] = replacement[consumed : consumed + amount]
        consumed += amount
        current = struct.unpack_from("<H", image, fat_offset + current * 2)[0]
    if consumed != len(replacement) or current < 0xFFF8:
        raise Am2XilinxDcentMediaError("FAT replacement chain length mismatch")
    readback = _fat16_files(bytes(output))
    if readback[filename] != replacement:
        raise Am2XilinxDcentMediaError("FAT replacement readback mismatch")
    for name, content in files.items():
        if name != filename and readback.get(name) != content:
            raise Am2XilinxDcentMediaError(f"unrelated FAT artifact changed: {name}")
    return bytes(output)


def _result(
    *,
    state: str,
    success: bool,
    target: str,
    payload_board_target: str,
    source_path: Path,
    output_path: Path,
    manifest_path: Path,
    sha256_path: Path,
    source_image_sha256: str,
    output_image_sha256: str = "",
    dcent_ramdisk_sha256: str = "",
    encoded_update_sha256: str = "",
    dcent_ramdisk_manifest_path: Path | None = None,
    dcent_ramdisk_manifest_sha256: str = "",
    ramdisk_manifest_binding_verified: bool = False,
    init_surface_allowlist_verified: bool = False,
    pid1_binary_self_hash_binding_verified: bool = False,
    pid1_external_media_gate_release_attested: bool = False,
    ramdisk_provenance_verified: bool = False,
    external_media_policy_contract_verified: bool = False,
    materialization: bool = False,
    media_write: bool = False,
    operator_boot: bool = False,
    hardware_identity_binding: str = "not-supplied",
    message: str,
) -> Am2XilinxDcentMediaResult:
    return Am2XilinxDcentMediaResult(
        state=state,
        success=success,
        target=target,
        payload_board_target=payload_board_target,
        source_path=str(source_path),
        output_path=str(output_path),
        manifest_path=str(manifest_path),
        sha256_path=str(sha256_path),
        source_image_sha256=source_image_sha256,
        output_image_sha256=output_image_sha256,
        dcent_ramdisk_sha256=dcent_ramdisk_sha256,
        dcent_ramdisk_manifest_path=(
            str(dcent_ramdisk_manifest_path) if dcent_ramdisk_manifest_path else ""
        ),
        dcent_ramdisk_manifest_sha256=dcent_ramdisk_manifest_sha256,
        ramdisk_manifest_binding_verified=ramdisk_manifest_binding_verified,
        init_surface_allowlist_verified=init_surface_allowlist_verified,
        pid1_binary_self_hash_binding_verified=pid1_binary_self_hash_binding_verified,
        pid1_external_media_gate_release_attested=pid1_external_media_gate_release_attested,
        ramdisk_provenance_verified=ramdisk_provenance_verified,
        external_media_policy_contract_verified=external_media_policy_contract_verified,
        encoded_update_sha256=encoded_update_sha256,
        proof_scope="exact-pinned-static-codec-and-host-artifact-readback",
        maturity="Experimental",
        device_contact="none",
        network_contact="none",
        block_device_write="none",
        host_artifact_materialization_authorized=materialization,
        experimental_external_media_write_authorized=media_write,
        experimental_operator_boot_authorized=operator_boot,
        hardware_identity_binding=hardware_identity_binding,
        hardware_identity_witnessed=False,
        signature_trust_verified=False,
        detached_signature_state=(
            "original-third-party-signature-preserved-and-stale; exact BOOT.BIN "
            "statically patches resident RSA verification before boot dispatch"
        ),
        vendor_nand_execution_authorized=False,
        persistent_storage_write_authorized=False,
        cold_boot_witnessed=False,
        requires_sd_present=True,
        message=message,
    )


def prepare_am2_xilinx_dcent_media(
    target: str,
    source_path: Path,
    dcent_ramdisk_path: Path,
    output_path: Path,
    *,
    payload_board_target: str = "",
    observed_hardware_target: str = "",
    dcent_ramdisk_manifest_path: Path | None = None,
    execute: bool = False,
    acknowledge_experimental_boot: bool = False,
) -> Am2XilinxDcentMediaResult:
    """Plan or create an exact target-bound Experimental DCENT SD image."""

    profile = AM2_XILINX_RECOVERY_PROFILES.get(target)
    if profile is None or profile.source_form not in {"raw-disk", "tar-gzip-raw-disk"}:
        raise Am2XilinxDcentMediaError("target has no complete exact Xilinx SD image")
    if not profile.dcent_build_target:
        raise Am2XilinxDcentMediaError(
            "the exact vendor codec is verified, but this profile has no registered "
            "DCENT build target; payload relabelling and operator boot remain denied"
        )
    selected_board_target = profile.dcent_build_target
    if payload_board_target and payload_board_target != selected_board_target:
        raise Am2XilinxDcentMediaError(
            "payload board target is not the profile-declared DCENT build target"
        )
    try:
        recovery_analysis, image = _inspect(target, Path(source_path))
        output, manifest = _preflight_output_paths(Path(output_path), Path(source_path))
    except Am2XilinxRecoveryError as exc:
        raise Am2XilinxDcentMediaError(str(exc)) from exc
    sha_path = Path(f"{output}.sha256")
    if os.path.lexists(sha_path):
        raise Am2XilinxDcentMediaError("output SHA sidecar must not already exist")

    ramdisk_source = Path(dcent_ramdisk_path)
    ramdisk_manifest_source = (
        Path(dcent_ramdisk_manifest_path)
        if dcent_ramdisk_manifest_path is not None
        else Path(f"{ramdisk_source}.manifest.json")
    )
    try:
        ramdisk_resolved = ramdisk_source.resolve(strict=True)
        ramdisk_manifest_resolved = ramdisk_manifest_source.resolve(strict=True)
        source_resolved = Path(source_path).resolve(strict=True)
    except OSError as exc:
        raise Am2XilinxDcentMediaError(f"cannot resolve protected input: {exc}") from exc
    protected = {
        _path_key(ramdisk_resolved),
        _path_key(ramdisk_manifest_resolved),
        _path_key(source_resolved),
    }
    if _path_key(output) in protected or _path_key(manifest) in protected or _path_key(sha_path) in protected:
        raise Am2XilinxDcentMediaError("output path aliases a protected input")
    if _path_key(ramdisk_resolved) == _path_key(source_resolved):
        raise Am2XilinxDcentMediaError("recovery source and DCENT ramdisk must be distinct")
    if (
        _path_key(ramdisk_manifest_resolved) == _path_key(ramdisk_resolved)
        or _path_key(ramdisk_manifest_resolved) == _path_key(source_resolved)
    ):
        raise Am2XilinxDcentMediaError(
            "ramdisk producer manifest aliases a protected binary input"
        )

    ramdisk = _read_regular_single_link(ramdisk_source)
    ramdisk_manifest_bytes = _read_regular_single_link(
        ramdisk_manifest_source,
        label="DCENT ramdisk producer manifest",
        minimum_bytes=2,
        maximum_bytes=MAX_RAMDISK_MANIFEST_BYTES,
    )
    _ramdisk_manifest, ramdisk_manifest_hash = _validate_ramdisk_producer_manifest(
        ramdisk_manifest_bytes,
        ramdisk_path=ramdisk_source,
        ramdisk=ramdisk,
        expected_board_target=selected_board_target,
    )
    try:
        ramdisk_info = validate_dcent_legacy_ramdisk(
            ramdisk, expected_board_target=selected_board_target
        )
    except Am2XilinxPayloadCodecError as exc:
        raise Am2XilinxDcentMediaError(str(exc)) from exc
    files = _fat16_files(image)
    try:
        _vendor_decoded, codec_analysis = decode_vendor_update(
            target=target,
            boot=files["BOOT.BIN"],
            encoded_update=files["update.image.gz"],
        )
        encoded = encode_update_for_exact_boot(
            target=target,
            boot=files["BOOT.BIN"],
            exact_vendor_update=files["update.image.gz"],
            dcent_legacy_ramdisk=ramdisk,
        )
        readback_ramdisk, readback_info = decode_candidate_update(
            target=target,
            boot=files["BOOT.BIN"],
            encoded_update=encoded,
        )
    except Am2XilinxPayloadCodecError as exc:
        raise Am2XilinxDcentMediaError(str(exc)) from exc
    if readback_ramdisk != ramdisk or readback_info != ramdisk_info:
        raise Am2XilinxDcentMediaError("encoded payload semantic readback mismatch")
    built_image = _replace_exact_fat16_file(image, "update.image.gz", encoded)
    built_files = _fat16_files(built_image)
    if built_files["update.image.gz.sig"] != files["update.image.gz.sig"]:
        raise Am2XilinxDcentMediaError("detached signature bytes changed unexpectedly")

    image_hash = _sha256(built_image)
    ramdisk_hash = _sha256(ramdisk)
    encoded_hash = _sha256(encoded)
    if not execute:
        return _result(
            state="experimental-plan-ready-no-output",
            success=True,
            target=target,
            payload_board_target=selected_board_target,
            source_path=Path(source_path),
            output_path=output,
            manifest_path=manifest,
            sha256_path=sha_path,
            source_image_sha256=recovery_analysis.image_sha256,
            output_image_sha256=image_hash,
            dcent_ramdisk_sha256=ramdisk_hash,
            dcent_ramdisk_manifest_path=ramdisk_manifest_source,
            dcent_ramdisk_manifest_sha256=ramdisk_manifest_hash,
            ramdisk_manifest_binding_verified=True,
            init_surface_allowlist_verified=True,
            pid1_binary_self_hash_binding_verified=True,
            pid1_external_media_gate_release_attested=False,
            ramdisk_provenance_verified=False,
            external_media_policy_contract_verified=False,
            encoded_update_sha256=encoded_hash,
            materialization=True,
            message=(
                "Exact BOOT/RSA-bypass/codec/FAT/target and init-surface structure "
                "validated; release provenance, policy semantics, and boot remain unproven."
            ),
        )
    if not acknowledge_experimental_boot:
        return _result(
            state="experimental-boot-acknowledgement-required",
            success=False,
            target=target,
            payload_board_target=selected_board_target,
            source_path=Path(source_path),
            output_path=output,
            manifest_path=manifest,
            sha256_path=sha_path,
            source_image_sha256=recovery_analysis.image_sha256,
            output_image_sha256=image_hash,
            dcent_ramdisk_sha256=ramdisk_hash,
            dcent_ramdisk_manifest_path=ramdisk_manifest_source,
            dcent_ramdisk_manifest_sha256=ramdisk_manifest_hash,
            ramdisk_manifest_binding_verified=True,
            init_surface_allowlist_verified=True,
            pid1_binary_self_hash_binding_verified=True,
            pid1_external_media_gate_release_attested=False,
            ramdisk_provenance_verified=False,
            external_media_policy_contract_verified=False,
            encoded_update_sha256=encoded_hash,
            materialization=True,
            message="Acknowledge host artifact generation at the unwitnessed boot boundary.",
        )
    if observed_hardware_target != target:
        return _result(
            state="exact-hardware-target-observation-required",
            success=False,
            target=target,
            payload_board_target=selected_board_target,
            source_path=Path(source_path),
            output_path=output,
            manifest_path=manifest,
            sha256_path=sha_path,
            source_image_sha256=recovery_analysis.image_sha256,
            output_image_sha256=image_hash,
            dcent_ramdisk_sha256=ramdisk_hash,
            dcent_ramdisk_manifest_path=ramdisk_manifest_source,
            dcent_ramdisk_manifest_sha256=ramdisk_manifest_hash,
            ramdisk_manifest_binding_verified=True,
            init_surface_allowlist_verified=True,
            pid1_binary_self_hash_binding_verified=True,
            pid1_external_media_gate_release_attested=False,
            ramdisk_provenance_verified=False,
            external_media_policy_contract_verified=False,
            encoded_update_sha256=encoded_hash,
            materialization=True,
            message=(
                "No output was created. Supply the exact observed Xilinx hardware "
                "target and bind it to this profile; model-labelled media is not "
                "physical PCB/SoC proof."
            ),
        )

    flags = (
        os.O_RDWR
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    descriptors: dict[Path, int] = {}
    success = False
    document = {
        "schema": MANIFEST_SCHEMA,
        "target": target,
        "payload_board_target": selected_board_target,
        "hardware_identity_binding": (
            "operator-asserted-exact-target:" + observed_hardware_target
        ),
        "hardware_identity_witnessed": False,
        "model": recovery_analysis.model,
        "source_path_name": Path(source_path).name,
        "source_kind": recovery_analysis.source_kind,
        "source_sha256": recovery_analysis.source_sha256,
        "source_image_sha256": recovery_analysis.image_sha256,
        "source_lineage": "exact-held-third-party-xilinx-sd-installer",
        "output_image": output.name,
        "output_image_size_bytes": IMAGE_BYTES,
        "output_image_sha256": image_hash,
        "boot_sha256": codec_analysis.boot_sha256,
        "vendor_update_sha256": codec_analysis.encoded_update_sha256,
        "dcent_ramdisk_sha256": ramdisk_hash,
        "dcent_ramdisk_producer_manifest_name": ramdisk_manifest_source.name,
        "dcent_ramdisk_producer_manifest_sha256": ramdisk_manifest_hash,
        "ramdisk_manifest_binding_verified": True,
        "init_surface_allowlist_verified": True,
        "pid1_binary_self_hash_binding_verified": True,
        "pid1_external_media_gate_release_attested": False,
        "ramdisk_provenance_verified": False,
        "external_media_policy_contract_verified": False,
        "dcent_cpio_sha256": ramdisk_info.cpio_sha256,
        "encoded_dcent_update_sha256": encoded_hash,
        "detached_signature_state": (
            "original-third-party-signature-preserved-and-stale; exact BOOT.BIN "
            "statically patches resident RSA verification before boot dispatch"
        ),
        "proof_scope": "exact-pinned-static-codec-and-host-artifact-readback",
        "maturity": "Experimental",
        "default_runtime_policy": "candidate-idle-first-management-structure-unverified",
        "host_artifact_materialization_authorized": True,
        "experimental_external_media_write_authorized": True,
        "experimental_operator_boot_authorized": False,
        "signature_trust_verified": False,
        "vendor_nand_execution_authorized": False,
        "persistent_storage_write_authorized": False,
        "requires_sd_present": True,
        "cold_boot_witnessed": False,
        "device_contact": "none",
        "block_device_write": "none",
    }
    manifest_bytes = (json.dumps(document, indent=2, sort_keys=True) + "\n").encode()
    sha_bytes = f"{image_hash}  {output.name}\n".encode("ascii")
    try:
        for path in (output, manifest, sha_path):
            descriptors[path] = os.open(path, flags, 0o600)
            if not _owned_identity(path, descriptors[path]):
                raise Am2XilinxDcentMediaError("exclusive output identity was not retained")
        for path, content in (
            (output, built_image),
            (manifest, manifest_bytes),
            (sha_path, sha_bytes),
        ):
            descriptor = descriptors[path]
            _write_all(descriptor, content)
            os.fsync(descriptor)
            os.lseek(descriptor, 0, os.SEEK_SET)
            digest = hashlib.sha256()
            count = 0
            while True:
                chunk = os.read(descriptor, 1024 * 1024)
                if not chunk:
                    break
                count += len(chunk)
                digest.update(chunk)
            if count != len(content) or digest.hexdigest() != _sha256(content):
                raise Am2XilinxDcentMediaError(f"published output readback mismatch: {path}")
            if not _owned_identity(path, descriptor):
                raise Am2XilinxDcentMediaError("output identity changed during publication")
        success = True
    finally:
        owned = {
            path: _owned_identity(path, descriptor)
            for path, descriptor in descriptors.items()
        }
        for descriptor in descriptors.values():
            os.close(descriptor)
        if not success:
            for path in (sha_path, manifest, output):
                if owned.get(path, False):
                    try:
                        path.unlink()
                    except OSError:
                        pass
    return _result(
        state="experimental-host-artifact-generated-readback-verified",
        success=True,
        target=target,
        payload_board_target=selected_board_target,
        source_path=Path(source_path),
        output_path=output,
        manifest_path=manifest,
        sha256_path=sha_path,
        source_image_sha256=recovery_analysis.image_sha256,
        output_image_sha256=image_hash,
        dcent_ramdisk_sha256=ramdisk_hash,
        dcent_ramdisk_manifest_path=ramdisk_manifest_source,
        dcent_ramdisk_manifest_sha256=ramdisk_manifest_hash,
        ramdisk_manifest_binding_verified=True,
        init_surface_allowlist_verified=True,
        pid1_binary_self_hash_binding_verified=True,
        pid1_external_media_gate_release_attested=False,
        ramdisk_provenance_verified=False,
        external_media_policy_contract_verified=False,
        encoded_update_sha256=encoded_hash,
        materialization=True,
        media_write=True,
        operator_boot=False,
        hardware_identity_binding=(
            "operator-asserted-exact-target:" + observed_hardware_target
        ),
        message=(
            "Experimental DCENT host image generated and fully read back. Artifact "
            "construction is verified; boot authorization remains withheld pending "
            "release provenance, early-init fail-closed proof, and exact hardware witness."
        ),
    )


__all__ = [
    "Am2XilinxDcentMediaError",
    "Am2XilinxDcentMediaResult",
    "MANIFEST_SCHEMA",
    "prepare_am2_xilinx_dcent_media",
]
